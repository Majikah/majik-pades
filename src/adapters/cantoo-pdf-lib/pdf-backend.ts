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

interface PdfLibObject {}

interface PdfLibClass<T extends PdfLibObject> {
  readonly prototype: T;
}

interface PdfLibName extends PdfLibObject {
  decodeText(): string;
}

interface PdfLibNameFactory extends PdfLibClass<PdfLibName> {
  of(value: string): PdfLibName;
}

interface PdfLibNumber extends PdfLibObject {
  asNumber(): number;
}

interface PdfLibNumberFactory extends PdfLibClass<PdfLibNumber> {
  of(value: number): PdfLibNumber;
}

interface PdfLibText extends PdfLibObject {
  decodeText(): string;
}

interface PdfLibStringFactory extends PdfLibClass<PdfLibText> {
  of(value: string): PdfLibText;
}

interface PdfLibHexString extends PdfLibObject {
  asBytes(): Uint8Array;
  decodeText(): string;
}

interface PdfLibHexStringFactory extends PdfLibClass<PdfLibHexString> {
  of(value: string): PdfLibHexString;
}

interface PdfLibInvalidObjectFactory {
  of(value: Uint8Array): PdfLibObject;
}

interface PdfLibArray extends PdfLibObject {
  size(): number;
  get(index: number): PdfLibObject;
  push(value: PdfLibObject): void;
  lookup<T extends PdfLibObject>(index: number, type: PdfLibClass<T>): T;
}

interface PdfLibArrayFactory extends PdfLibClass<PdfLibArray> {}

interface PdfLibDictionary extends PdfLibObject {
  get(key: PdfLibName): PdfLibObject | undefined;
  set(key: PdfLibName, value: PdfLibObject): void;
  lookupMaybe<T extends PdfLibObject>(key: PdfLibName, type: PdfLibClass<T>): T | undefined;
  lookup<T extends PdfLibObject>(key: PdfLibName, type: PdfLibClass<T>): T;
}

interface PdfLibDictionaryFactory extends PdfLibClass<PdfLibDictionary> {
  withContext(context: PdfLibContext): PdfLibDictionary;
}

interface PdfLibReference extends PdfLibObject {
  toString(): string;
}

interface PdfLibPageNode extends PdfLibDictionary {
  addAnnot(reference: PdfLibReference): void;
}

interface PdfLibPage {
  readonly ref: PdfLibReference;
  readonly node: PdfLibPageNode;
}

interface PdfLibWidget {
  readonly dict: PdfLibDictionary;
  getRectangle(): { readonly x: number; readonly y: number; readonly width: number; readonly height: number };
}

interface PdfLibAcroSignature {
  readonly dict: PdfLibDictionary;
  getWidgets(): PdfLibWidget[];
}

interface PdfLibAcroField {
  readonly dict: PdfLibDictionary;
  FT?(): PdfLibName;
  getWidgets?(): PdfLibWidget[];
}

interface PdfLibFormField {
  getName(): string;
  readonly acroField: PdfLibAcroField;
}

interface PdfLibForm {
  getFields(): PdfLibFormField[];
  getFieldMaybe(name: string): PdfLibFormField | undefined;
}

interface PdfLibAcroForm {
  readonly dict: PdfLibDictionary;
  addField(reference: PdfLibReference): void;
}

interface PdfLibContext {
  enumerateIndirectObjects(): readonly (readonly [PdfLibReference, PdfLibObject])[];
  getObjectRef(value: PdfLibObject): PdfLibReference | undefined;
  register(value: PdfLibObject): PdfLibReference;
  lookupMaybe<T extends PdfLibObject>(value: PdfLibObject | undefined, type: PdfLibClass<T>): T | undefined;
  obj(value: readonly number[]): PdfLibArray;
}

interface PdfLibDocument {
  readonly isEncrypted: boolean;
  readonly context: PdfLibContext;
  readonly catalog: { getOrCreateAcroForm(): PdfLibAcroForm };
  getPages(): PdfLibPage[];
  getForm(): PdfLibForm;
  findPageForAnnotationRef(reference: PdfLibReference): PdfLibPage | undefined;
  save(options: {
    readonly addDefaultPage: boolean;
    readonly updateFieldAppearances: boolean;
    readonly useObjectStreams: boolean;
    readonly rewrite: boolean;
  }): Promise<Uint8Array>;
}

interface PdfLibDocumentLoadOptions {
  readonly ignoreEncryption: boolean;
  readonly throwOnInvalidObject: boolean;
  readonly warnOnInvalidObjects: boolean;
  readonly updateMetadata: boolean;
  readonly forIncrementalUpdate: boolean;
  readonly preserveXFA: boolean;
  readonly capNumbers: boolean;
}

interface PdfLibDocumentFactory {
  load(document: Uint8Array, options: PdfLibDocumentLoadOptions): Promise<PdfLibDocument>;
}

/** Public export surface required from the optional @cantoo/pdf-lib peer. */
export interface CantooPdfLibrary {
  readonly PDFDocument: PdfLibDocumentFactory;
  readonly PDFDict: PdfLibDictionaryFactory;
  readonly PDFArray: PdfLibArrayFactory;
  readonly PDFName: PdfLibNameFactory;
  readonly PDFNumber: PdfLibNumberFactory;
  readonly PDFString: PdfLibStringFactory;
  readonly PDFHexString: PdfLibHexStringFactory;
  readonly PDFInvalidObject: PdfLibInvalidObjectFactory;
}

const BYTE_RANGE_DIGITS = 16;
const BYTE_RANGE_MARKER = `[0 ${"0".repeat(BYTE_RANGE_DIGITS)} ${"0".repeat(BYTE_RANGE_DIGITS)} ${"0".repeat(BYTE_RANGE_DIGITS)}]`;
const CONTENTS_MARKER_OCTET = "A5";
const PDF_WHITESPACE = new Set([0x00, 0x09, 0x0a, 0x0c, 0x0d, 0x20]);

/**
 * Incremental PDF implementation using Cantoo's object model. CMS creation,
 * ByteRange semantics, exact Contents-gap validation, and append-only checks
 * remain owned by MajikPAdES rather than delegated to the PDF dependency.
 */
export class CantooPdfBackend implements PdfBackend {
  private readonly limits: PdfBackendLimits;

  constructor(
    private readonly library: CantooPdfLibrary,
    limits: Partial<PdfBackendLimits> = {},
  ) {
    this.limits = Object.freeze({ ...DEFAULT_PDF_BACKEND_LIMITS, ...limits });
    validateLimits(this.limits);
  }

  /** Dynamically load the optional @cantoo/pdf-lib peer without hard-coupling the package. */
  static async create(
    limits: Partial<PdfBackendLimits> = {},
  ): Promise<CantooPdfBackend> {
    const moduleSpecifier: string = "@cantoo/pdf-lib";
    let candidate: unknown;
    try {
      candidate = await import(moduleSpecifier);
    } catch (error: unknown) {
      const detail = error instanceof Error ? error.message : "module loading failed";
      throw new Error(
        `The PDF backend requires the optional peer @cantoo/pdf-lib. Install a compatible 2.x release. ${detail}`,
        { cause: error },
      );
    }
    if (!isCantooPdfLibrary(candidate)) {
      throw new TypeError("@cantoo/pdf-lib does not expose the PDF primitives required by MajikPAdES.");
    }
    return new CantooPdfBackend(candidate, limits);
  }

  /** Parse bounded PDF structure and expose signature fields and signed revisions. */
  async inspect(document: Uint8Array): Promise<PdfDocumentSnapshot> {
    this.assertDocumentSize(document);
    const pdf = await this.load(document, false);
    const revisionCount = countPdfRevisions(document);
    const pdfVersion = readPdfVersion(document);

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
    const objects = pdf.context.enumerateIndirectObjects();
    this.assertObjectAndPageLimits(objects.length, pages.length);
    const pageIndices = new Map<string, number>();
    pages.forEach((page, index) => pageIndices.set(page.ref.toString(), index));

    const fields: PdfSignatureFieldOptions[] = [];
    const signatures: PdfSignatureSnapshot[] = [];
    for (const field of pdf.getForm().getFields()) {
      const fieldType = field.acroField.FT?.() ??
        field.acroField.dict.lookupMaybe(this.library.PDFName.of("FT"), this.library.PDFName);
      if (!fieldType || fieldType.decodeText() !== "Sig") continue;

      const widgets = field.acroField.getWidgets?.();
      if (!widgets || widgets.length === 0) {
        throw new TypeError(`PDF signature field "${field.getName()}" has no widget annotation.`);
      }
      const widget = widgets[0];
      if (!widget) {
        throw new TypeError(`PDF signature field "${field.getName()}" has no readable widget annotation.`);
      }
      const widgetRef = pdf.context.getObjectRef(widget.dict);
      const page = widgetRef ? pdf.findPageForAnnotationRef(widgetRef) : undefined;
      if (!page) {
        throw new TypeError(`PDF signature field "${field.getName()}" is not associated with a page annotation.`);
      }
      const pageIndex = pageIndices.get(page.ref.toString());
      if (pageIndex === undefined) {
        throw new TypeError(`PDF signature field "${field.getName()}" resolves to an unknown page.`);
      }
      const rectangle = widget.getRectangle();
      const fieldOptions = createPdfSignatureFieldOptions({
        name: field.getName(),
        page: pageIndex,
        rect: [
          rectangle.x,
          rectangle.y,
          rectangle.x + rectangle.width,
          rectangle.y + rectangle.height,
        ],
      });
      fields.push(fieldOptions);

      const signatureReference = field.acroField.dict.get(this.library.PDFName.of("V"));
      const signatureDictionary = pdf.context.lookupMaybe(signatureReference, this.library.PDFDict);
      if (!signatureDictionary) continue;

      const byteRange = readByteRange(signatureDictionary, this.library);
      const revisionLength = byteRange[2] + byteRange[3];
      const gap: PdfContentsGap = { start: byteRange[1], end: byteRange[2] };
      validatePdfByteRange(byteRange, revisionLength, gap);
      if (revisionLength > document.length) {
        throw new TypeError(`PDF signature "${field.getName()}" covers bytes beyond the document.`);
      }
      const contents = signatureDictionary.lookupMaybe(
        this.library.PDFName.of("Contents"),
        this.library.PDFHexString,
      );
      if (!contents) {
        throw new TypeError(`PDF signature "${field.getName()}" has no hexadecimal Contents value.`);
      }
      const contentBytes = contents.asBytes();
      const rawContentBytes = decodePdfContentsToken(document, gap);
      if (!equalBytes(contentBytes, rawContentBytes)) {
        throw new TypeError(`PDF signature "${field.getName()}" ByteRange does not identify its Contents token.`);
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
          `PDF signature "${field.getName()}" does not satisfy the PAdES CMS structure policy: ${cmsValidation.diagnostics.map((item) => item.code).join(", ")}`,
        );
      }

      const subFilter = signatureDictionary.lookupMaybe(
        this.library.PDFName.of("SubFilter"),
        this.library.PDFName,
      )?.decodeText() ?? "unknown";
      const fieldLock = readFieldLock(
        field.acroField.dict,
        signatureDictionary,
        pdf.context,
        this.library,
      );
      const docMdpPermission = readDocMdpPermission(signatureDictionary, this.library);
      const signatureRevision = countPdfRevisions(document.subarray(0, revisionLength));
      if (signatureRevision === 0) {
        throw new TypeError(`PDF signature "${field.getName()}" does not terminate at a PDF revision boundary.`);
      }
      signatures.push(Object.freeze({
        fieldName: field.getName(),
        subFilter,
        byteRange,
        contents: new Uint8Array(contentBytes),
        signerInfoCount,
        revision: signatureRevision,
        ...(fieldLock === undefined ? {} : { fieldLock }),
        ...(docMdpPermission === undefined ? {} : { docMdpPermission }),
      }));
    }

    if (signatures.length > this.limits.maxSignatures) {
      throw new RangeError("PDF signature count exceeds maxSignatures.");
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

  /**
   * Append an unsigned signature field and fixed-size signature dictionary.
   * The returned document contains a patched ByteRange and an empty Contents
   * slot ready for an external CMS signer.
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

    const pdf = await this.load(document, true);
    if (pdf.isEncrypted) {
      throw new Error("Signing encrypted PDFs is not supported by this backend without an explicit decryption workflow.");
    }
    const existingSnapshot = await this.inspect(document);
    for (const signature of existingSnapshot.signatures) {
      if (signature.docMdpPermission !== undefined) {
        throw new Error(
          `PDF is certified with DocMDP permission P=${signature.docMdpPermission}; adding a new signature field is not supported because it may violate the certification.`,
        );
      }
      if (signature.fieldLock && isFieldLocked(signature.fieldLock, safeField.name)) {
        throw new Error(
          `PDF signature field policy locks the requested field "${safeField.name}".`,
        );
      }
    }
    const pages = pdf.getPages();
    const objects = pdf.context.enumerateIndirectObjects();
    this.assertObjectAndPageLimits(objects.length, pages.length);
    if (safeField.page >= pages.length) throw new RangeError("PDF signature field page is outside the document.");
    const targetPage = pages[safeField.page];
    if (!targetPage) throw new RangeError("PDF signature field page could not be resolved.");
    const form = pdf.getForm();
    if (form.getFieldMaybe(safeField.name)) {
      throw new TypeError(`PDF form field "${safeField.name}" already exists; choose a new signature field name.`);
    }

    const context = pdf.context;
    const signatureDictionary = this.library.PDFDict.withContext(context);
    signatureDictionary.set(this.library.PDFName.of("Type"), this.library.PDFName.of("Sig"));
    signatureDictionary.set(this.library.PDFName.of("Filter"), this.library.PDFName.of("Adobe.PPKLite"));
    signatureDictionary.set(this.library.PDFName.of("SubFilter"), this.library.PDFName.of("ETSI.CAdES.detached"));
    const byteRangeMarker = new TextEncoder().encode(BYTE_RANGE_MARKER);
    signatureDictionary.set(
      this.library.PDFName.of("ByteRange"),
      this.library.PDFInvalidObject.of(byteRangeMarker),
    );
    const contentsMarker = CONTENTS_MARKER_OCTET.repeat(contentsCapacity);
    signatureDictionary.set(
      this.library.PDFName.of("Contents"),
      this.library.PDFHexString.of(contentsMarker),
    );
    if (safeField.reason !== undefined) {
      signatureDictionary.set(this.library.PDFName.of("Reason"), this.library.PDFString.of(safeField.reason));
    }
    if (safeField.location !== undefined) {
      signatureDictionary.set(this.library.PDFName.of("Location"), this.library.PDFString.of(safeField.location));
    }
    if (safeField.contactInfo !== undefined) {
      signatureDictionary.set(this.library.PDFName.of("ContactInfo"), this.library.PDFString.of(safeField.contactInfo));
    }

    const signatureReference = context.register(signatureDictionary);
    const fieldDictionary = this.library.PDFDict.withContext(context);
    fieldDictionary.set(this.library.PDFName.of("FT"), this.library.PDFName.of("Sig"));
    fieldDictionary.set(this.library.PDFName.of("T"), this.library.PDFString.of(safeField.name));
    fieldDictionary.set(this.library.PDFName.of("Type"), this.library.PDFName.of("Annot"));
    fieldDictionary.set(this.library.PDFName.of("Subtype"), this.library.PDFName.of("Widget"));
    fieldDictionary.set(this.library.PDFName.of("F"), this.library.PDFNumber.of(4));
    fieldDictionary.set(this.library.PDFName.of("P"), targetPage.ref);
    fieldDictionary.set(
      this.library.PDFName.of("Rect"),
      context.obj([...safeField.rect]),
    );
    fieldDictionary.set(this.library.PDFName.of("V"), signatureReference);

    const fieldReference = context.register(fieldDictionary);
    targetPage.node.addAnnot(fieldReference);
    const acroForm = pdf.catalog.getOrCreateAcroForm();
    acroForm.addField(fieldReference);
    acroForm.dict.set(this.library.PDFName.of("SigFlags"), this.library.PDFNumber.of(3));

    const appendedDocument = await pdf.save({
      addDefaultPage: false,
      updateFieldAppearances: false,
      useObjectStreams: false,
      rewrite: false,
    });
    assertOriginalPrefixUnchanged(document, appendedDocument);

    const byteRangeMarkerOffset = findUniqueBytes(appendedDocument, byteRangeMarker);
    const contentsMarkerBytes = new TextEncoder().encode(contentsMarker);
    const contentsHexOffset = findUniqueBytes(appendedDocument, contentsMarkerBytes);
    const gap: PdfContentsGap = {
      start: contentsHexOffset - 1,
      end: contentsHexOffset + contentsMarkerBytes.length + 1,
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

  /** Embed externally produced detached CMS DER without changing PDF offsets. */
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
        `CMS SignedData failed PAdES structure validation: ${validation.diagnostics.map((item) => item.code).join(", ")}`,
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

  private async load(document: Uint8Array, incremental: boolean): Promise<PdfLibDocument> {
    return this.library.PDFDocument.load(new Uint8Array(document), {
      ignoreEncryption: true,
      throwOnInvalidObject: true,
      warnOnInvalidObjects: false,
      updateMetadata: false,
      forIncrementalUpdate: incremental,
      preserveXFA: true,
      capNumbers: true,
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

  private assertObjectAndPageLimits(objectCount: number, pageCount: number): void {
    if (objectCount > this.limits.maxIndirectObjects) {
      throw new RangeError("PDF indirect object count exceeds maxIndirectObjects.");
    }
    if (pageCount > this.limits.maxPages) {
      throw new RangeError("PDF page count exceeds maxPages.");
    }
  }
}

/** Load the optional PDF implementation and construct the MajikPAdES adapter. */
export async function createCantooPdfBackend(
  limits: Partial<PdfBackendLimits> = {},
): Promise<CantooPdfBackend> {
  return CantooPdfBackend.create(limits);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function hasStaticMethod(value: unknown, method: string): boolean {
  return typeof value === "function" && typeof Reflect.get(value, method) === "function";
}

function isCantooPdfLibrary(value: unknown): value is CantooPdfLibrary {
  if (!isRecord(value)) return false;
  return hasStaticMethod(value.PDFDocument, "load") &&
    hasStaticMethod(value.PDFDict, "withContext") &&
    hasStaticMethod(value.PDFName, "of") &&
    hasStaticMethod(value.PDFNumber, "of") &&
    hasStaticMethod(value.PDFString, "of") &&
    hasStaticMethod(value.PDFHexString, "of") &&
    hasStaticMethod(value.PDFInvalidObject, "of") &&
    typeof value.PDFArray === "function";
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
      throw new RangeError(`PDF backend limit ${name} must be a positive safe integer.`);
    }
  }
}

function readByteRange(
  signatureDictionary: PdfLibDictionary,
  library: CantooPdfLibrary,
): PdfByteRange {
  const array = signatureDictionary.lookupMaybe(
    library.PDFName.of("ByteRange"),
    library.PDFArray,
  );
  if (!array || array.size() !== 4) {
    throw new TypeError("PDF signature ByteRange must contain exactly four numbers.");
  }
  const first = array.lookup(0, library.PDFNumber).asNumber();
  const second = array.lookup(1, library.PDFNumber).asNumber();
  const third = array.lookup(2, library.PDFNumber).asNumber();
  const fourth = array.lookup(3, library.PDFNumber).asNumber();
  return Object.freeze([first, second, third, fourth] as const);
}

function readFieldLock(
  fieldDictionary: PdfLibDictionary,
  signatureDictionary: PdfLibDictionary,
  context: PdfLibContext,
  library: CantooPdfLibrary,
): PdfFieldLock | undefined {
  const directLock = fieldDictionary.lookupMaybe(library.PDFName.of("Lock"), library.PDFDict);
  if (directLock) return parseFieldLock(directLock, context, library);

  const references = signatureDictionary.lookupMaybe(
    library.PDFName.of("Reference"),
    library.PDFArray,
  );
  if (!references) return undefined;
  let fieldMdpCount = 0;
  let fieldMdpLock: PdfFieldLock | undefined;
  for (let index = 0; index < references.size(); index += 1) {
    const reference = references.lookup(index, library.PDFDict);
    const transform = reference.lookupMaybe(
      library.PDFName.of("TransformMethod"),
      library.PDFName,
    )?.decodeText();
    if (transform !== "FieldMDP") continue;
    fieldMdpCount += 1;
    const parameters = reference.lookupMaybe(
      library.PDFName.of("TransformParams"),
      library.PDFDict,
    );
    if (!parameters) {
      throw new TypeError("PDF FieldMDP transform is missing its TransformParams dictionary.");
    }
    fieldMdpLock = parseFieldLock(parameters, context, library);
  }
  if (fieldMdpCount > 1) {
    throw new TypeError("Multiple FieldMDP transforms are not supported.");
  }
  return fieldMdpLock;
}

function parseFieldLock(
  lock: PdfLibDictionary,
  context: PdfLibContext,
  library: CantooPdfLibrary,
): PdfFieldLock {
  const action = lock.lookupMaybe(library.PDFName.of("Action"), library.PDFName)?.decodeText();
  const effectiveAction = action ?? "All";
  if (effectiveAction !== "All" && effectiveAction !== "Include" && effectiveAction !== "Exclude") {
    throw new TypeError("PDF FieldMDP Lock dictionary has an unsupported Action.");
  }
  const fieldsArray = lock.lookupMaybe(library.PDFName.of("Fields"), library.PDFArray);
  if (effectiveAction !== "All" && !fieldsArray) {
    throw new TypeError("PDF FieldMDP Include/Exclude actions require a Fields array.");
  }
  const fields: string[] = [];
  if (fieldsArray) {
    for (let index = 0; index < fieldsArray.size(); index += 1) {
      const value = fieldsArray.get(index);
      const text = context.lookupMaybe(value, library.PDFString)?.decodeText() ??
        context.lookupMaybe(value, library.PDFHexString)?.decodeText();
      if (text === undefined || text.length === 0) {
        throw new TypeError("PDF FieldMDP Fields array contains a non-string or empty field name.");
      }
      fields.push(text);
    }
  }
  return Object.freeze({ action: effectiveAction, fields: Object.freeze(fields) });
}

function isFieldLocked(lock: PdfFieldLock, fieldName: string): boolean {
  if (lock.action === "All") return true;
  const explicitlyListed = lock.fields.includes(fieldName);
  return lock.action === "Include" ? explicitlyListed : !explicitlyListed;
}

function readDocMdpPermission(
  signatureDictionary: PdfLibDictionary,
  library: CantooPdfLibrary,
): 1 | 2 | 3 | undefined {
  const references = signatureDictionary.lookupMaybe(
    library.PDFName.of("Reference"),
    library.PDFArray,
  );
  if (!references) return undefined;
  let permission: 1 | 2 | 3 | undefined;
  for (let index = 0; index < references.size(); index += 1) {
    const reference = references.lookup(index, library.PDFDict);
    const transform = reference.lookupMaybe(library.PDFName.of("TransformMethod"), library.PDFName)?.decodeText();
    if (transform !== "DocMDP") continue;
    if (permission !== undefined) {
      throw new TypeError("Multiple DocMDP transforms are not supported.");
    }
    const parameters = reference.lookupMaybe(library.PDFName.of("TransformParams"), library.PDFDict);
    if (!parameters) {
      throw new TypeError("PDF DocMDP transform is missing its TransformParams dictionary.");
    }
    const value = parameters.lookupMaybe(library.PDFName.of("P"), library.PDFNumber)?.asNumber() ?? 2;
    if (value === 1 || value === 2 || value === 3) permission = value;
    else throw new TypeError("PDF DocMDP TransformParams must contain permission P=1, 2, or 3.");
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
    if (nibble < 0) throw new TypeError("PDF Contents token contains a non-hexadecimal character.");
    if (highNibble === undefined) highNibble = nibble;
    else {
      octets.push((highNibble << 4) | nibble);
      highNibble = undefined;
    }
  }
  if (highNibble !== undefined) throw new TypeError("PDF Contents token contains an odd number of hexadecimal digits.");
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
  for (let index = 0; index < left.length; index += 1) difference |= left[index]! ^ right[index]!;
  return difference === 0;
}

function readDerPrefixLength(contents: Uint8Array): number {
  if (contents.length < 2) throw new TypeError("PDF signature CMS Contents is truncated.");
  let offset = 2;
  const firstLength = contents[1]!;
  let contentLength = firstLength;
  if (firstLength >= 0x80) {
    const count = firstLength & 0x7f;
    if (count === 0 || count > 6 || 2 + count > contents.length || contents[2]! === 0) {
      throw new TypeError("PDF signature CMS DER length is malformed.");
    }
    contentLength = 0;
    for (let index = 0; index < count; index += 1) {
      contentLength = contentLength * 256 + contents[2 + index]!;
      if (!Number.isSafeInteger(contentLength)) throw new RangeError("CMS DER length exceeds the safe integer range.");
    }
    offset = 2 + count;
    if (contentLength < 0x80) throw new TypeError("CMS DER length is not minimally encoded.");
  }
  const total = offset + contentLength;
  if (total > contents.length) throw new TypeError("CMS DER value exceeds the signature Contents buffer.");
  for (let index = total; index < contents.length; index += 1) {
    if (contents[index]! !== 0) throw new TypeError("PDF signature Contents padding must consist of zero octets.");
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
  return `[0 ${values[0].toString().padStart(BYTE_RANGE_DIGITS, "0")} ${values[1].toString().padStart(BYTE_RANGE_DIGITS, "0")} ${values[2].toString().padStart(BYTE_RANGE_DIGITS, "0")}]`;
}

function findUniqueBytes(document: Uint8Array, needle: Uint8Array): number {
  let found = -1;
  for (let offset = 0; offset <= document.length - needle.length; offset += 1) {
    let match = true;
    for (let index = 0; index < needle.length; index += 1) {
      if (document[offset + index]! !== needle[index]!) {
        match = false;
        break;
      }
    }
    if (match) {
      if (found !== -1) throw new TypeError("PDF signature placeholder marker is not unique.");
      found = offset;
    }
  }
  if (found === -1) throw new TypeError("PDF signature placeholder marker was not found after incremental save.");
  return found;
}

function assertOriginalPrefixUnchanged(original: Uint8Array, updated: Uint8Array): void {
  if (updated.length <= original.length) {
    throw new TypeError("PDF backend did not append a new incremental revision.");
  }
  for (let index = 0; index < original.length; index += 1) {
    if (original[index]! !== updated[index]!) {
      throw new TypeError(`PDF backend rewrote the original signed revision at byte ${index}.`);
    }
  }
}

function countPdfRevisions(document: Uint8Array): number {
  let count = 0;
  const marker = [0x25, 0x25, 0x45, 0x4f, 0x46]; // %%EOF
  for (let offset = 0; offset <= document.length - marker.length; offset += 1) {
    if (offset > 0 && document[offset - 1] !== 0x0a && document[offset - 1] !== 0x0d) {
      continue;
    }
    let match = true;
    for (let index = 0; index < marker.length; index += 1) {
      if (document[offset + index]! !== marker[index]!) {
        match = false;
        break;
      }
    }
    if (!match) continue;
    const after = offset + marker.length;
    if ((after === document.length || document[after]! === 0x0a || document[after]! === 0x0d) &&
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
    if (document[keywordStart + index]! !== keyword[index]!) return false;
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
  if (!match) throw new TypeError("Input does not contain a PDF header in the first 1024 bytes.");
  return match[1]!;
}

/** Create the signature input using only the two ByteRange-covered segments. */
export function getPreparedPdfSignatureInput(prepared: PreparedPdfSignature): Uint8Array {
  const gap: PdfContentsGap = {
    start: prepared.contentsOffset,
    end: prepared.contentsOffset + prepared.contentsCapacity * 2 + 2,
  };
  return extractPdfSignedBytes(prepared.document, prepared.byteRange, prepared.document.length, gap);
}
