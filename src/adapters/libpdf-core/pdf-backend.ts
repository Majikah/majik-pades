import type { PdfBackend } from "../../core/pdf/pdf-backend.js";
import {
  createPdfByteRange,
  embedPdfContents,
  extractPdfSignedBytes,
  validatePdfByteRange,
  type PdfByteRange,
  type PdfContentsGap,
} from "../../core/pdf/byte-range.js";
import {
  DEFAULT_PDF_BACKEND_LIMITS,
  type PdfBackendLimits,
  type PdfDocumentSnapshot,
  type PdfFieldLock,
  type PdfSignatureFieldOptions,
  type PdfSignatureSnapshot,
  type PreparedPdfSignature,
} from "../../core/pdf/types.js";
import { createPdfSignatureFieldOptions } from "../../core/utils/constructors.js";
import { countCmsSignerInfos, decodeCmsSignedData } from "../../core/cms/codec.js";
import { validatePadesCmsStructure } from "../../core/cms/validate.js";
import { strictAsn1Codec } from "../../core/asn1/strict-codec.js";

interface LibPdfByteWriter {
  writeBytes(bytes: Uint8Array): void;
}

interface LibPdfObject {
  readonly type: string;
  toBytes(writer: LibPdfByteWriter): void;
}

interface LibPdfReference extends LibPdfObject {
  toString(): string;
}

interface LibPdfName extends LibPdfObject {
  readonly type: "name";
  readonly value: string;
}

interface LibPdfNumber extends LibPdfObject {
  readonly type: "number";
  readonly value: number;
}

interface LibPdfString extends LibPdfObject {
  readonly type: "string";
  readonly bytes: Uint8Array;
  readonly format: "literal" | "hex";
  asString(): string;
}

type LibPdfResolver = (reference: LibPdfReference) => LibPdfObject | null;

interface LibPdfArray extends LibPdfObject {
  readonly type: "array";
  readonly length: number;
  at(index: number, resolver?: LibPdfResolver): LibPdfObject | undefined;
  push(...values: LibPdfObject[]): void;
}

interface LibPdfDictionary extends LibPdfObject {
  readonly type: "dict" | "stream";
  get(key: string, resolver?: LibPdfResolver): LibPdfObject | undefined;
  set(key: string, value: LibPdfObject): void;
  getArray(key: string, resolver?: LibPdfResolver): LibPdfArray | undefined;
  getDict(key: string, resolver?: LibPdfResolver): LibPdfDictionary | undefined;
  getName(key: string, resolver?: LibPdfResolver): LibPdfName | undefined;
  getNumber(key: string, resolver?: LibPdfResolver): LibPdfNumber | undefined;
  getString(key: string, resolver?: LibPdfResolver): LibPdfString | undefined;
}

interface LibPdfWidget {
  readonly rect: readonly [number, number, number, number];
  readonly pageRef: LibPdfReference | null;
  readonly ref: LibPdfReference | null;
}

interface LibPdfSignatureField {
  readonly name: string;
  getDict(): LibPdfDictionary;
  getRef(): LibPdfReference | null;
  getWidgets(): LibPdfWidget[];
  getSignatureDict(): LibPdfDictionary | null;
}

interface LibPdfForm {
  getSignatureFields(): LibPdfSignatureField[];
  getField(name: string): object | undefined;
  createSignatureField(name: string): LibPdfSignatureField;
}

interface LibPdfPage {
  readonly ref: LibPdfReference;
  readonly dict: LibPdfDictionary;
}

interface LibPdfRegistry {
  readonly nextObjectNumber: number;
  register(value: LibPdfObject): LibPdfReference;
}

interface LibPdfDocument {
  readonly isEncrypted: boolean;
  readonly recoveredViaBruteForce: boolean;
  readonly context: {
    readonly registry: LibPdfRegistry;
  };
  getPages(): LibPdfPage[];
  getForm(): LibPdfForm | null;
  getOrCreateForm(): LibPdfForm;
  getObject(reference: LibPdfReference): LibPdfObject | null;
  canSaveIncrementally(): string | null;
  save(options?: { readonly incremental?: boolean }): Promise<Uint8Array>;
}

interface LibPdfLibrary {
  readonly PDF: {
    load(
      bytes: Uint8Array,
      options?: { readonly lenient?: boolean },
    ): Promise<LibPdfDocument>;
  };
  readonly PdfArray: new () => LibPdfArray;
  readonly PdfDict: new () => LibPdfDictionary;
  readonly PdfName: {
    of(value: string): LibPdfName;
  };
  readonly PdfNumber: {
    of(value: number): LibPdfNumber;
  };
  readonly PdfString: {
    fromBytes(value: Uint8Array): LibPdfString;
    fromString(value: string): LibPdfString;
  };
}

interface LibPdfRawObject extends LibPdfObject {
  readonly type: "raw";
  readonly bytes: Uint8Array;
}

const BYTE_RANGE_DIGITS = 16;
const BYTE_RANGE_MARKER = "[0 " +
  "0".repeat(BYTE_RANGE_DIGITS) + " " +
  "0".repeat(BYTE_RANGE_DIGITS) + " " +
  "0".repeat(BYTE_RANGE_DIGITS) + "]";
const CONTENTS_MARKER_OCTET = 0xa5;
const PDF_WHITESPACE = new Set([0x00, 0x09, 0x0a, 0x0c, 0x0d, 0x20]);

/**
 * PDF backend using the public @libpdf/core parser, form/object APIs, and
 * incremental writer. MajikPAdES retains ownership of CMS, ByteRange,
 * Contents reservation, and all cryptographic policy.
 */
export class LibPdfBackend implements PdfBackend {
  private readonly limits: PdfBackendLimits;

  constructor(
    private readonly library: LibPdfLibrary,
    limits: Partial<PdfBackendLimits> = {},
  ) {
    this.limits = Object.freeze({ ...DEFAULT_PDF_BACKEND_LIMITS, ...limits });
    validateLimits(this.limits);
  }

  /** Dynamically load the optional @libpdf/core peer. */
  static async create(
    limits: Partial<PdfBackendLimits> = {},
  ): Promise<LibPdfBackend> {
    const moduleSpecifier: string = "@libpdf/core";
    let candidate: unknown;
    try {
      candidate = await import(moduleSpecifier);
    } catch (error: unknown) {
      const detail = error instanceof Error ? error.message : "module loading failed";
      throw new Error(
        "The PDF backend requires the optional @libpdf/core peer at version 0.5.4. " +
          "Install the peer before constructing this adapter. " + detail,
        { cause: error },
      );
    }
    if (!isLibPdfLibrary(candidate)) {
      throw new TypeError("@libpdf/core does not expose the public PDF and object APIs required by MajikPAdES.");
    }
    return new LibPdfBackend(candidate, limits);
  }

  /** Parse a PDF in strict mode and inspect its signature fields. */
  async inspect(document: Uint8Array): Promise<PdfDocumentSnapshot> {
    this.assertDocumentSize(document);
    const pdf = await this.load(document);
    return this.inspectLoaded(document, pdf);
  }

  /**
   * Append a signature field and fixed-size signature dictionary.
   *
   * LibPDF is used only as the PDF parser/object model/incremental writer.
   * The ByteRange and Contents tokens are patched by MajikPAdES after save.
   */
  async prepareIncrementalSignature(
    document: Uint8Array,
    field: PdfSignatureFieldOptions,
    contentsCapacity: number,
  ): Promise<PreparedPdfSignature> {
    this.assertDocumentSize(document);
    const safeField = createPdfSignatureFieldOptions(field);
    if (!Number.isSafeInteger(contentsCapacity) || contentsCapacity <= 0 ||
        contentsCapacity > this.limits.maxContentsBytes) {
      throw new RangeError("PDF signature Contents capacity is outside the configured bounds.");
    }

    const pdf = await this.load(document);
    if (pdf.isEncrypted) {
      throw new Error("Signing encrypted PDFs is not supported by this backend without an explicit decryption workflow.");
    }

    const existingSnapshot = this.inspectLoaded(document, pdf);
    for (const signature of existingSnapshot.signatures) {
      if (signature.docMdpPermission !== undefined) {
        throw new Error(
          "PDF is certified with DocMDP permission P=" + signature.docMdpPermission +
            "; adding a new signature field is not supported because it may violate the certification.",
        );
      }
      if (signature.fieldLock && isFieldLocked(signature.fieldLock, safeField.name)) {
        throw new Error(
          'PDF signature field policy locks the requested field "' + safeField.name + '".',
        );
      }
    }

    const incrementalBlocker = pdf.canSaveIncrementally();
    if (incrementalBlocker !== null) {
      throw new Error(
        "LibPDF cannot safely save this document incrementally (" + incrementalBlocker +
          "). A full rewrite is not allowed by the MajikPAdES signing backend.",
      );
    }

    const pages = pdf.getPages();
    this.assertObjectAndPageLimits(pdf, pages.length);
    if (safeField.page >= pages.length) {
      throw new RangeError("PDF signature field page is outside the document.");
    }
    const targetPage = pages[safeField.page];
    if (!targetPage) {
      throw new RangeError("PDF signature field page could not be resolved.");
    }

    const form = pdf.getOrCreateForm();
    if (form.getField(safeField.name)) {
      throw new TypeError(
        'PDF form field "' + safeField.name + '" already exists; choose a new signature field name.',
      );
    }

    const signatureField = form.createSignatureField(safeField.name);
    const fieldDictionary = signatureField.getDict();
    const fieldReference = signatureField.getRef();
    const kids = fieldDictionary.getArray("Kids");
    if (!fieldReference || !kids) {
      throw new TypeError("LibPDF did not create a reference and Kids array for the signature field.");
    }

    const signatureDictionary = new this.library.PdfDict();
    signatureDictionary.set("Type", this.library.PdfName.of("Sig"));
    signatureDictionary.set("Filter", this.library.PdfName.of("Adobe.PPKLite"));
    signatureDictionary.set("SubFilter", this.library.PdfName.of("ETSI.CAdES.detached"));
    const byteRangeMarker = new TextEncoder().encode(BYTE_RANGE_MARKER);
    signatureDictionary.set("ByteRange", new LibPdfRaw(byteRangeMarker));
    const contentsMarker = new Uint8Array(contentsCapacity);
    contentsMarker.fill(CONTENTS_MARKER_OCTET);
    signatureDictionary.set("Contents", this.library.PdfString.fromBytes(contentsMarker));
    if (safeField.reason !== undefined) {
      signatureDictionary.set("Reason", this.library.PdfString.fromString(safeField.reason));
    }
    if (safeField.location !== undefined) {
      signatureDictionary.set("Location", this.library.PdfString.fromString(safeField.location));
    }
    if (safeField.contactInfo !== undefined) {
      signatureDictionary.set("ContactInfo", this.library.PdfString.fromString(safeField.contactInfo));
    }

    const signatureReference = pdf.context.registry.register(signatureDictionary);
    fieldDictionary.set("V", signatureReference);

    const widgetDictionary = new this.library.PdfDict();
    widgetDictionary.set("Type", this.library.PdfName.of("Annot"));
    widgetDictionary.set("Subtype", this.library.PdfName.of("Widget"));
    widgetDictionary.set("Parent", fieldReference);
    widgetDictionary.set("P", targetPage.ref);
    widgetDictionary.set("F", this.library.PdfNumber.of(4));
    const rectangle = new this.library.PdfArray();
    for (const coordinate of safeField.rect) {
      rectangle.push(this.library.PdfNumber.of(coordinate));
    }
    widgetDictionary.set("Rect", rectangle);

    const widgetReference = pdf.context.registry.register(widgetDictionary);
    kids.push(widgetReference);

    const resolve = (reference: LibPdfReference): LibPdfObject | null =>
      pdf.getObject(reference);
    let pageAnnotations = targetPage.dict.getArray("Annots", resolve);
    if (!pageAnnotations) {
      pageAnnotations = new this.library.PdfArray();
      targetPage.dict.set("Annots", pageAnnotations);
    }
    pageAnnotations.push(widgetReference);

    const appendedDocument = await pdf.save({ incremental: true });
    assertOriginalPrefixUnchanged(document, appendedDocument);

    const byteRangeMarkerOffset = findUniqueBytes(
      appendedDocument,
      byteRangeMarker,
      document.length,
    );
    const contentsMarkerBytes = new TextEncoder().encode(bytesToUpperHex(contentsMarker));
    const contentsPayloadOffset = findUniqueBytes(
      appendedDocument,
      contentsMarkerBytes,
      document.length,
    );
    const gap: PdfContentsGap = {
      start: contentsPayloadOffset - 1,
      end: contentsPayloadOffset + contentsMarkerBytes.length + 1,
    };
    const byteRange = createPdfByteRange(appendedDocument.length, gap);
    const byteRangeText = formatByteRange(byteRange);
    if (byteRangeText.length !== byteRangeMarker.length) {
      throw new RangeError("PDF ByteRange offsets exceed the fixed-width placeholder.");
    }

    const preparedDocument = new Uint8Array(appendedDocument);
    preparedDocument.set(new TextEncoder().encode(byteRangeText), byteRangeMarkerOffset);
    validatePdfByteRange(byteRange, preparedDocument.length, gap);

    return Object.freeze({
      document: preparedDocument,
      byteRange,
      contentsOffset: gap.start,
      contentsCapacity,
      fieldName: safeField.name,
      revision: countPdfRevisions(preparedDocument),
    });
  }

  /** Embed detached CMS DER into the reserved Contents token without moving offsets. */
  async embedSignature(
    prepared: PreparedPdfSignature,
    cmsSignedData: Uint8Array,
  ): Promise<Uint8Array> {
    if (cmsSignedData.length === 0 || cmsSignedData.length > this.limits.maxContentsBytes) {
      throw new RangeError("CMS signature is empty or exceeds maxContentsBytes.");
    }
    const cms = decodeCmsSignedData(cmsSignedData, strictAsn1Codec);
    const validation = validatePadesCmsStructure(cms);
    if (!validation.valid) {
      throw new TypeError(
        "CMS SignedData failed PAdES structure validation: " +
          validation.diagnostics.map((item) => item.code).join(", "),
      );
    }
    const gap: PdfContentsGap = {
      start: prepared.contentsOffset,
      end: prepared.contentsOffset + (prepared.contentsCapacity * 2) + 2,
    };
    validatePdfByteRange(prepared.byteRange, prepared.document.length, gap);
    extractPdfSignedBytes(prepared.document, prepared.byteRange, prepared.document.length, gap);
    return embedPdfContents(prepared.document, gap, cmsSignedData);
  }

  private async load(document: Uint8Array): Promise<LibPdfDocument> {
    const pdf = await this.library.PDF.load(new Uint8Array(document), { lenient: false });
    if (pdf.recoveredViaBruteForce) {
      throw new TypeError("LibPDF recovered this document through brute-force parsing; MajikPAdES requires strict parsing.");
    }
    return pdf;
  }

  private inspectLoaded(
    document: Uint8Array,
    pdf: LibPdfDocument,
  ): PdfDocumentSnapshot {
    const pdfVersion = readPdfVersion(document);
    const revisionCount = countPdfRevisions(document);
    if (pdf.isEncrypted) {
      return Object.freeze({
        pdfVersion,
        byteLength: document.length,
        revisionCount,
        encrypted: true,
        signatures: Object.freeze([]),
        fields: Object.freeze([]),
      });
    }

    const pages = pdf.getPages();
    this.assertObjectAndPageLimits(pdf, pages.length);
    const pageIndices = new Map<string, number>();
    const annotationPageIndices = new Map<string, number>();
    const resolve = (reference: LibPdfReference): LibPdfObject | null =>
      pdf.getObject(reference);

    for (let index = 0; index < pages.length; index += 1) {
      const page = pages[index];
      if (!page) continue;
      pageIndices.set(page.ref.toString(), index);
      const annotations = page.dict.getArray("Annots", resolve);
      if (!annotations) continue;
      for (let annotationIndex = 0; annotationIndex < annotations.length; annotationIndex += 1) {
        const annotation = annotations.at(annotationIndex);
        if (annotation && isLibPdfReference(annotation)) {
          annotationPageIndices.set(annotation.toString(), index);
        }
      }
    }

    const form = pdf.getForm();
    const signatureFields = form?.getSignatureFields() ?? [];
    if (signatureFields.length > this.limits.maxSignatures) {
      throw new RangeError("PDF signature field count exceeds maxSignatures.");
    }

    const fields: PdfSignatureFieldOptions[] = [];
    const signatures: PdfSignatureSnapshot[] = [];

    for (const field of signatureFields) {
      const widgets = field.getWidgets();
      const widget = widgets[0];
      if (widget) {
        if (!widget.pageRef) {
          throw new TypeError('PDF signature field "' + field.name + '" has a widget without a page reference.');
        }
        const directPageIndex = widget.pageRef
          ? pageIndices.get(widget.pageRef.toString())
          : undefined;
        const annotationPageIndex = widget.ref
          ? annotationPageIndices.get(widget.ref.toString())
          : undefined;
        const pageIndex = directPageIndex ?? annotationPageIndex;
        if (pageIndex === undefined) {
          throw new TypeError(
            'PDF signature field "' + field.name +
              '" cannot be associated with a page through widget /P or page /Annots.',
          );
        }
        fields.push(createPdfSignatureFieldOptions({
          name: field.name,
          page: pageIndex,
          rect: widget.rect,
        }));
      }

      const signatureDictionary = field.getSignatureDict();
      if (!signatureDictionary) continue;

      const byteRange = readByteRange(signatureDictionary);
      const revisionLength = byteRange[2] + byteRange[3];
      const gap: PdfContentsGap = { start: byteRange[1], end: byteRange[2] };
      validatePdfByteRange(byteRange, revisionLength, gap);
      if (revisionLength > document.length) {
        throw new TypeError('PDF signature "' + field.name + '" covers bytes beyond the document.');
      }

      const contents = signatureDictionary.getString("Contents", resolve);
      if (!contents || contents.format !== "hex") {
        throw new TypeError('PDF signature "' + field.name + '" has no hexadecimal Contents value.');
      }
      const contentBytes = new Uint8Array(contents.bytes);
      const rawContentBytes = decodePdfContentsToken(document, gap);
      if (!equalBytes(contentBytes, rawContentBytes)) {
        throw new TypeError('PDF signature "' + field.name + '" ByteRange does not identify its Contents token.');
      }
      if (contentBytes.length > this.limits.maxContentsBytes) {
        throw new RangeError("PDF CMS Contents exceeds maxContentsBytes.");
      }

      const signerInfoCount = countCmsSignerInfos(contentBytes, strictAsn1Codec);
      const cmsLength = readDerPrefixLength(contentBytes);
      const cms = decodeCmsSignedData(contentBytes.subarray(0, cmsLength), strictAsn1Codec);
      const cmsValidation = validatePadesCmsStructure(cms);
      if (!cmsValidation.valid || signerInfoCount !== 1) {
        throw new TypeError(
          'PDF signature "' + field.name + '" does not satisfy the PAdES CMS structure policy: ' +
            cmsValidation.diagnostics.map((item) => item.code).join(", "),
        );
      }

      const subFilter = signatureDictionary.getName("SubFilter", resolve)?.value ?? "unknown";
      const fieldLock = readFieldLock(field.getDict(), signatureDictionary, pdf);
      const docMdpPermission = readDocMdpPermission(signatureDictionary, pdf);
      const signatureRevision = countPdfRevisions(document.subarray(0, revisionLength));
      if (signatureRevision === 0) {
        throw new TypeError('PDF signature "' + field.name + '" does not terminate at a recognized PDF revision boundary.');
      }

      signatures.push(Object.freeze({
        fieldName: field.name,
        subFilter,
        byteRange,
        contents: new Uint8Array(contentBytes),
        signerInfoCount,
        revision: signatureRevision,
        ...(fieldLock === undefined ? {} : { fieldLock }),
        ...(docMdpPermission === undefined ? {} : { docMdpPermission }),
      }));
    }

    return Object.freeze({
      pdfVersion,
      byteLength: document.length,
      revisionCount,
      encrypted: false,
      signatures: Object.freeze(signatures),
      fields: Object.freeze(fields),
    });
  }

  private assertDocumentSize(document: Uint8Array): void {
    if (!(document instanceof Uint8Array) || document.length === 0) {
      throw new TypeError("PDF document must be a non-empty Uint8Array.");
    }
    if (document.length > this.limits.maxDocumentBytes) {
      throw new RangeError("PDF document exceeds maxDocumentBytes.");
    }
  }

  private assertObjectAndPageLimits(pdf: LibPdfDocument, pageCount: number): void {
    const highestObjectNumber = Math.max(0, pdf.context.registry.nextObjectNumber - 1);
    if (highestObjectNumber > this.limits.maxIndirectObjects) {
      throw new RangeError(
        "PDF object-number high-water mark exceeds maxIndirectObjects; this is a conservative post-parse bound, not a parser allocation limit.",
      );
    }
    if (pageCount > this.limits.maxPages) {
      throw new RangeError("PDF page count exceeds maxPages.");
    }
  }
}

/** Load the optional LibPDF implementation and construct the MajikPAdES adapter. */
export async function createLibPdfBackend(
  limits: Partial<PdfBackendLimits> = {},
): Promise<LibPdfBackend> {
  return LibPdfBackend.create(limits);
}

/** Construct a structurally compatible raw PDF syntax object for ByteRange. */
class LibPdfRaw implements LibPdfRawObject {
  readonly type = "raw" as const;

  constructor(readonly bytes: Uint8Array) {}

  toBytes(writer: LibPdfByteWriter): void {
    writer.writeBytes(this.bytes);
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function isLibPdfReference(value: LibPdfObject): value is LibPdfReference {
  return value.type === "ref" && typeof Reflect.get(value, "toString") === "function";
}

function isLibPdfNumber(value: LibPdfObject): value is LibPdfNumber {
  return value.type === "number" &&
    typeof Reflect.get(value, "value") === "number";
}

function isLibPdfString(value: LibPdfObject): value is LibPdfString {
  return value.type === "string" &&
    Reflect.get(value, "bytes") instanceof Uint8Array &&
    typeof Reflect.get(value, "asString") === "function";
}

function isLibPdfDictionary(value: LibPdfObject): value is LibPdfDictionary {
  return (value.type === "dict" || value.type === "stream") &&
    typeof Reflect.get(value, "get") === "function" &&
    typeof Reflect.get(value, "set") === "function";
}

function hasStaticMethod(value: unknown, method: string): boolean {
  return typeof value === "function" && typeof Reflect.get(value, method) === "function";
}

function isLibPdfLibrary(value: unknown): value is LibPdfLibrary {
  if (!isRecord(value)) return false;
  return hasStaticMethod(value.PDF, "load") &&
    typeof value.PdfArray === "function" &&
    typeof value.PdfDict === "function" &&
    hasStaticMethod(value.PdfName, "of") &&
    hasStaticMethod(value.PdfNumber, "of") &&
    hasStaticMethod(value.PdfString, "fromBytes") &&
    hasStaticMethod(value.PdfString, "fromString");
}

function validateLimits(limits: PdfBackendLimits): void {
  const values: readonly [keyof PdfBackendLimits, number][] = [
    ["maxDocumentBytes", limits.maxDocumentBytes],
    ["maxIndirectObjects", limits.maxIndirectObjects],
    ["maxPages", limits.maxPages],
    ["maxSignatures", limits.maxSignatures],
    ["maxContentsBytes", limits.maxContentsBytes],
  ];
  for (const [name, value] of values) {
    if (!Number.isSafeInteger(value) || value <= 0) {
      throw new RangeError("PDF backend limit " + name + " must be a positive safe integer.");
    }
  }
}

function readByteRange(signatureDictionary: LibPdfDictionary): PdfByteRange {
  const array = signatureDictionary.getArray("ByteRange");
  if (!array || array.length !== 4) {
    throw new TypeError("PDF signature ByteRange must contain exactly four numbers.");
  }
  const values: number[] = [];
  for (let index = 0; index < 4; index += 1) {
    const item = array.at(index);
    if (!item || item.type !== "number") {
      throw new TypeError("PDF signature ByteRange values must be numbers.");
    }
    const value = item.value;
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new TypeError("PDF signature ByteRange values must be non-negative safe integers.");
    }
    values.push(value);
  }
  return Object.freeze([values[0]!, values[1]!, values[2]!, values[3]!] as const);
}

function asDictionary(
  value: LibPdfObject | undefined,
  pdf: LibPdfDocument,
): LibPdfDictionary | undefined {
  if (!value) return undefined;
  const resolved = isLibPdfReference(value)
    ? pdf.getObject(value) ?? undefined
    : value;
  return resolved && isLibPdfDictionary(resolved) ? resolved : undefined;
}

function readFieldLock(
  fieldDictionary: LibPdfDictionary,
  signatureDictionary: LibPdfDictionary,
  pdf: LibPdfDocument,
): PdfFieldLock | undefined {
  const resolve = (reference: LibPdfReference): LibPdfObject | null =>
    pdf.getObject(reference);
  const directLock = fieldDictionary.getDict("Lock", resolve);
  if (directLock) return parseFieldLock(directLock, pdf);

  const references = signatureDictionary.getArray("Reference", resolve);
  if (!references) return undefined;
  let fieldMdpCount = 0;
  let fieldMdpLock: PdfFieldLock | undefined;

  for (let index = 0; index < references.length; index += 1) {
    const reference = asDictionary(references.at(index, resolve), pdf);
    if (!reference) {
      throw new TypeError("PDF signature Reference array contains a non-dictionary value.");
    }
    const transform = reference.getName("TransformMethod", resolve)?.value;
    if (transform !== "FieldMDP") continue;
    fieldMdpCount += 1;
    const parameters = reference.getDict("TransformParams", resolve);
    if (!parameters) {
      throw new TypeError("PDF FieldMDP transform is missing its TransformParams dictionary.");
    }
    fieldMdpLock = parseFieldLock(parameters, pdf);
  }
  if (fieldMdpCount > 1) {
    throw new TypeError("Multiple FieldMDP transforms are not supported.");
  }
  return fieldMdpLock;
}

function parseFieldLock(
  lock: LibPdfDictionary,
  pdf: LibPdfDocument,
): PdfFieldLock {
  const resolve = (reference: LibPdfReference): LibPdfObject | null =>
    pdf.getObject(reference);
  const action = lock.getName("Action", resolve)?.value ?? "All";
  if (action !== "All" && action !== "Include" && action !== "Exclude") {
    throw new TypeError("PDF FieldMDP Lock dictionary has an unsupported Action.");
  }
  const fieldsArray = lock.getArray("Fields", resolve);
  if (action !== "All" && !fieldsArray) {
    throw new TypeError("PDF FieldMDP Include/Exclude actions require a Fields array.");
  }

  const fields: string[] = [];
  if (fieldsArray) {
    for (let index = 0; index < fieldsArray.length; index += 1) {
      const value = fieldsArray.at(index, resolve);
      if (!value || value.type !== "string") {
        throw new TypeError("PDF FieldMDP Fields array contains a non-string value.");
      }
      const text = value.asString();
      if (text.length === 0) {
        throw new TypeError("PDF FieldMDP Fields array contains an empty field name.");
      }
      fields.push(text);
    }
  }
  return Object.freeze({ action, fields: Object.freeze(fields) });
}

function isFieldLocked(lock: PdfFieldLock, fieldName: string): boolean {
  if (lock.action === "All") return true;
  const explicitlyListed = lock.fields.includes(fieldName);
  return lock.action === "Include" ? explicitlyListed : !explicitlyListed;
}

function readDocMdpPermission(
  signatureDictionary: LibPdfDictionary,
  pdf: LibPdfDocument,
): 1 | 2 | 3 | undefined {
  const resolve = (reference: LibPdfReference): LibPdfObject | null =>
    pdf.getObject(reference);
  const references = signatureDictionary.getArray("Reference", resolve);
  if (!references) return undefined;

  let permission: 1 | 2 | 3 | undefined;
  for (let index = 0; index < references.length; index += 1) {
    const reference = asDictionary(references.at(index, resolve), pdf);
    if (!reference) {
      throw new TypeError("PDF signature Reference array contains a non-dictionary value.");
    }
    const transform = reference.getName("TransformMethod", resolve)?.value;
    if (transform !== "DocMDP") continue;
    if (permission !== undefined) {
      throw new TypeError("Multiple DocMDP transforms are not supported.");
    }
    const parameters = reference.getDict("TransformParams", resolve);
    if (!parameters) {
      throw new TypeError("PDF DocMDP transform is missing its TransformParams dictionary.");
    }
    const value = parameters.getNumber("P", resolve)?.value ?? 2;
    if (value === 1 || value === 2 || value === 3) permission = value;
    else {
      throw new TypeError("PDF DocMDP TransformParams must contain permission P=1, 2, or 3.");
    }
  }
  return permission;
}

function decodePdfContentsToken(document: Uint8Array, gap: PdfContentsGap): Uint8Array {
  if (gap.start < 0 || gap.end > document.length || gap.end - gap.start < 2 ||
      document[gap.start]! !== 0x3c || document[gap.end - 1]! !== 0x3e) {
    throw new TypeError("PDF ByteRange gap does not span a complete hexadecimal Contents token.");
  }
  const octets: number[] = [];
  let highNibble: number | undefined;
  for (let index = gap.start + 1; index < gap.end - 1; index += 1) {
    const octet = document[index]!;
    if (PDF_WHITESPACE.has(octet)) continue;
    const nibble = hexNibble(octet);
    if (nibble < 0) {
      throw new TypeError("PDF Contents token contains a non-hexadecimal character.");
    }
    if (highNibble === undefined) highNibble = nibble;
    else {
      octets.push((highNibble << 4) | nibble);
      highNibble = undefined;
    }
  }
  if (highNibble !== undefined) {
    throw new TypeError("PDF Contents token contains an odd number of hexadecimal digits.");
  }
  return Uint8Array.from(octets);
}

function hexNibble(value: number): number {
  if (value >= 0x30 && value <= 0x39) return value - 0x30;
  if (value >= 0x41 && value <= 0x46) return value - 0x41 + 10;
  if (value >= 0x61 && value <= 0x66) return value - 0x61 + 10;
  return -1;
}

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) {
    difference |= left[index]! ^ right[index]!;
  }
  return difference === 0;
}

function readDerPrefixLength(contents: Uint8Array): number {
  if (contents.length < 2 || contents[0] !== 0x30) {
    throw new TypeError("PDF signature CMS Contents is not a DER SEQUENCE.");
  }
  let offset = 2;
  const firstLength = contents[1]!;
  let contentLength = firstLength;
  if (firstLength >= 0x80) {
    const count = firstLength & 0x7f;
    if (count === 0 || count > 6 || 2 + count > contents.length || contents[2] === 0) {
      throw new TypeError("PDF signature CMS DER length is malformed.");
    }
    contentLength = 0;
    for (let index = 0; index < count; index += 1) {
      contentLength = contentLength * 256 + contents[2 + index]!;
      if (!Number.isSafeInteger(contentLength)) {
        throw new RangeError("CMS DER length exceeds the safe integer range.");
      }
    }
    offset = 2 + count;
    if (contentLength < 0x80) {
      throw new TypeError("CMS DER length is not minimally encoded.");
    }
  }
  const total = offset + contentLength;
  if (total > contents.length) {
    throw new TypeError("CMS DER value exceeds the signature Contents buffer.");
  }
  for (let index = total; index < contents.length; index += 1) {
    if (contents[index]! !== 0) {
      throw new TypeError("PDF signature Contents padding must consist of zero octets.");
    }
  }
  return total;
}

function formatByteRange(range: PdfByteRange): string {
  const values: readonly [number, number, number] = [range[1], range[2], range[3]];
  for (const value of values) {
    if (value.toString().length > BYTE_RANGE_DIGITS) {
      throw new RangeError("PDF ByteRange value exceeds the fixed placeholder width.");
    }
  }
  return "[0 " +
    values[0].toString().padStart(BYTE_RANGE_DIGITS, "0") + " " +
    values[1].toString().padStart(BYTE_RANGE_DIGITS, "0") + " " +
    values[2].toString().padStart(BYTE_RANGE_DIGITS, "0") + "]";
}

function findUniqueBytes(document: Uint8Array, needle: Uint8Array, startOffset: number): number {
  let found = -1;
  for (let offset = startOffset; offset <= document.length - needle.length; offset += 1) {
    let match = true;
    for (let index = 0; index < needle.length; index += 1) {
      if (document[offset + index]! !== needle[index]!) {
        match = false;
        break;
      }
    }
    if (match) {
      if (found !== -1) {
        throw new TypeError("PDF signature placeholder marker is not unique in the appended revision.");
      }
      found = offset;
    }
  }
  if (found === -1) {
    throw new TypeError("PDF signature placeholder marker was not found in the appended revision.");
  }
  return found;
}

function assertOriginalPrefixUnchanged(original: Uint8Array, updated: Uint8Array): void {
  if (updated.length <= original.length) {
    throw new TypeError("LibPDF did not append a new incremental revision.");
  }
  for (let index = 0; index < original.length; index += 1) {
    if (original[index]! !== updated[index]!) {
      throw new TypeError("LibPDF rewrote the original PDF revision at byte " + index + ".");
    }
  }
}

function countPdfRevisions(document: Uint8Array): number {
  let count = 0;
  const marker = [0x25, 0x25, 0x45, 0x4f, 0x46];
  for (let offset = 0; offset <= document.length - marker.length; offset += 1) {
    if (offset > 0 && document[offset - 1] !== 0x0a && document[offset - 1] !== 0x0d) {
      continue;
    }
    let match = true;
    for (let index = 0; index < marker.length; index += 1) {
      if (document[offset + index]! !== marker[index]) {
        match = false;
        break;
      }
    }
    if (!match) continue;
    const after = offset + marker.length;
    if ((after === document.length || document[after] === 0x0a || document[after] === 0x0d) &&
        hasStartXrefBefore(document, offset)) {
      count += 1;
    }
  }
  return count;
}

function hasStartXrefBefore(document: Uint8Array, eofOffset: number): boolean {
  let cursor = eofOffset - 1;
  while (cursor >= 0 && isPdfWhitespace(document[cursor]!)) cursor -= 1;
  const digitEnd = cursor + 1;
  while (cursor >= 0 && document[cursor]! >= 0x30 && document[cursor]! <= 0x39) cursor -= 1;
  if (cursor + 1 === digitEnd) return false;
  const offsetText = new TextDecoder().decode(document.subarray(cursor + 1, digitEnd));
  const xrefOffset = Number(offsetText);
  if (!Number.isSafeInteger(xrefOffset) || xrefOffset < 0 || xrefOffset >= eofOffset) return false;
  while (cursor >= 0 && isPdfWhitespace(document[cursor]!)) cursor -= 1;
  const keyword = new TextEncoder().encode("startxref");
  if (cursor - keyword.length + 1 < 0) return false;
  const keywordStart = cursor - keyword.length + 1;
  for (let index = 0; index < keyword.length; index += 1) {
    if (document[keywordStart + index]! !== keyword[index]) return false;
  }
  return true;
}

function isPdfWhitespace(value: number): boolean {
  return value === 0x00 || value === 0x09 || value === 0x0a ||
    value === 0x0c || value === 0x0d || value === 0x20;
}

function readPdfVersion(document: Uint8Array): string {
  const sample = new TextDecoder().decode(document.subarray(0, Math.min(document.length, 1024)));
  const match = /%PDF-(\d+\.\d+)/.exec(sample);
  if (!match) {
    throw new TypeError("Input does not contain a PDF header in the first 1024 bytes.");
  }
  return match[1]!;
}

function bytesToUpperHex(bytes: Uint8Array): string {
  let output = "";
  for (const byte of bytes) {
    output += byte.toString(16).padStart(2, "0").toUpperCase();
  }
  return output;
}

/** Create the signing input using only the two ByteRange-covered segments. */
export function getPreparedPdfSignatureInput(prepared: PreparedPdfSignature): Uint8Array {
  const gap: PdfContentsGap = {
    start: prepared.contentsOffset,
    end: prepared.contentsOffset + prepared.contentsCapacity * 2 + 2,
  };
  return extractPdfSignedBytes(prepared.document, prepared.byteRange, prepared.document.length, gap);
}
