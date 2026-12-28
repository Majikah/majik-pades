import { createHash } from "node:crypto";
import { DEFAULT_ASN1_LIMITS } from "../../core/asn1/limits.js";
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
  type PdfDocumentTimeStampSnapshot,
  type PreparedPdfSignature,
  type PreparedPdfDocumentTimeStamp,
  type PdfDssValidationData,
} from "../../core/pdf/types.js";
import { createPdfSignatureFieldOptions } from "../../core/utils/constructors.js";
import {
  decodeCmsSignedData,
  getDerElementLength,
} from "../../core/cms/codec.js";
import { validatePadesCmsStructure } from "../../core/cms/validate.js";
import { strictAsn1Codec } from "../../core/asn1/strict-codec.js";
import { RFC3161_OIDS } from "../../core/timestamp/rfc3161.js";
import { SECURITY_LIMITS } from "../../core/security/limits.js";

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

interface LibPdfStream extends LibPdfDictionary {
  readonly type: "stream";
  getDecodedData(): Uint8Array;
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
  addWidget(widgetDictionary: LibPdfDictionary): LibPdfWidget;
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
    readonly catalog: { getDict(): LibPdfDictionary };
  };
  getPages(): LibPdfPage[];
  getForm(): LibPdfForm | null;
  getOrCreateForm(): LibPdfForm;
  getObject(reference: LibPdfReference): LibPdfObject | null;
  canSaveIncrementally(): string | null;
  save(options?: { readonly incremental?: boolean }): Promise<Uint8Array>;
}

/** Minimal structural subset of the @libpdf/core public API used by this adapter. */
export interface LibPdfLibrary {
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
  readonly PdfStream: {
    fromDict(entries: Record<string, LibPdfObject>, data: Uint8Array): LibPdfStream;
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
const MAX_DSS_VALIDATION_TOTAL_BYTES = SECURITY_LIMITS.maxDssTotalBytes;
const PDF_WHITESPACE = new Set([0x00, 0x09, 0x0a, 0x0c, 0x0d, 0x20]);

/**
 * PDF backend using the public @libpdf/core parser, form/object APIs, and
 * incremental writer. MajikPAdES retains ownership of CMS, ByteRange,
 * Contents reservation, and all cryptographic policy.
 */
export class LibPdfBackend implements PdfBackend {
  private readonly limits: PdfBackendLimits;

  /**
   * Create a PDF backend around the supported LibPDF public API.
   * @param library LibPDF constructors and loader functions used by the adapter.
   * @param limits Optional parser and allocation limits, restricted to package ceilings.
   */
  constructor(
    private readonly library: LibPdfLibrary,
    limits: Partial<PdfBackendLimits> = {},
  ) {
    this.limits = normalizeLimits(limits);
    if (!isLibPdfLibrary(library)) {
      throw new TypeError("LibPDF backend requires the supported public library API.");
    }
    Object.freeze(this);
  }

  /** Dynamically load the pinned @libpdf/core runtime dependency on first use. */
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
        "The required @libpdf/core@0.5.4 runtime dependency could not be loaded. " +
          "Verify that the package installation and export are intact. " + detail,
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
        contentsCapacity > this.limits.maxContentsBytes ||
        !Number.isSafeInteger(contentsCapacity * 2)) {
      throw new RangeError("PDF signature Contents capacity is outside the configured bounds.");
    }

    const pdf = await this.load(document);
    if (pdf.isEncrypted) {
      throw new Error("Signing encrypted PDFs is not supported by this backend without an explicit decryption workflow.");
    }

    const existingSnapshot = this.inspectLoaded(document, pdf);
    const catalog = pdf.context.catalog.getDict();
    const resolve = (reference: LibPdfReference): LibPdfObject | null =>
      pdf.getObject(reference);
    const effectivePdfVersion = catalog.getName("Version", resolve)?.value ?? existingSnapshot.pdfVersion;
    if (effectivePdfVersion !== "1.7" && !isPdf20(effectivePdfVersion)) {
      throw new TypeError("PAdES signature creation currently supports PDF 1.7 and PDF 2.0 documents only.");
    }
    if (!isPdf20(effectivePdfVersion)) {
      // ETSI EN 319 142-1 V1.3.1, 5.6.1: ExtensionLevel 2 declares
      // use of ETSI.CAdES.detached (6.3 requirement l) in PDF 1.7.
      ensurePdf17DssExtension(catalog, resolve, this.library, 2);
    }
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
    if (!fieldReference) {
      throw new TypeError("LibPDF did not create a reference for the signature field.");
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

    const widget = signatureField.addWidget(widgetDictionary);
    if (!widget.ref) {
      throw new TypeError("LibPDF did not register the signature widget.");
    }

    let pageAnnotations = targetPage.dict.getArray("Annots", resolve);
    if (!pageAnnotations) {
      pageAnnotations = new this.library.PdfArray();
      targetPage.dict.set("Annots", pageAnnotations);
    }
    pageAnnotations.push(widget.ref);

    const appendedDocument = await pdf.save({ incremental: true });
    this.assertDocumentSize(appendedDocument);
    assertOriginalPrefixUnchanged(document, appendedDocument);

    const byteRangeMarkerOffset = findUniqueBytes(
      appendedDocument,
      byteRangeMarker,
      document.length,
    );
    const contentsPayloadOffset = findUniqueHexContentsPayload(
      appendedDocument,
      contentsCapacity,
      document.length,
    );
    const gap: PdfContentsGap = {
      start: contentsPayloadOffset - 1,
      end: contentsPayloadOffset + (contentsCapacity * 2) + 1,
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
    this.assertDocumentSize(prepared.document);
    if (!Number.isSafeInteger(prepared.contentsCapacity) ||
        prepared.contentsCapacity <= 0 ||
        prepared.contentsCapacity > this.limits.maxContentsBytes ||
        !Number.isSafeInteger(prepared.contentsCapacity * 2)) {
      throw new RangeError("Prepared PDF Contents capacity is outside the configured bounds.");
    }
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

  /**
   * Prepare an invisible ETSI.RFC3161 /DocTimeStamp dictionary as an incremental
   * revision. Document timestamps are not subject to DocMDP signature-field
   * restrictions and intentionally contain no signer identity or reason fields.
   */
  async prepareDocumentTimeStamp(
    document: Uint8Array,
    fieldName: string,
    contentsCapacity: number,
  ): Promise<PreparedPdfDocumentTimeStamp> {
    this.assertDocumentSize(document);
    if (typeof fieldName !== "string" || fieldName.trim().length === 0 || fieldName.length > 256) {
      throw new TypeError("Document timestamp field name must be a non-empty string of at most 256 characters.");
    }
    if (!Number.isSafeInteger(contentsCapacity) || contentsCapacity <= 0 ||
        contentsCapacity > this.limits.maxContentsBytes || !Number.isSafeInteger(contentsCapacity * 2)) {
      throw new RangeError("Document timestamp Contents capacity is outside the configured bounds.");
    }
    const pdf = await this.load(document);
    if (pdf.isEncrypted) throw new Error("Document timestamps for encrypted PDFs require an explicit decryption workflow.");
    const catalog = pdf.context.catalog.getDict();
    const resolve = (reference: LibPdfReference): LibPdfObject | null =>
      pdf.getObject(reference);
    const effectivePdfVersion = catalog.getName("Version", resolve)?.value ?? readPdfVersion(document);
    if (effectivePdfVersion !== "1.7" && !isPdf20(effectivePdfVersion)) {
      throw new TypeError("PAdES document timestamps currently support PDF 1.7 and PDF 2.0 documents only.");
    }
    const existingSnapshot = this.inspectLoaded(document, pdf);
    if (!isPdf20(effectivePdfVersion)) {
      // ESIC ExtensionLevel 1 declares PDF 1.7 DSS/DocTimeStamp extensions.
      // When this document already contains ETSI.CAdES.detached signatures,
      // ExtensionLevel 2 must also be declared for the signature SubFilter.
      const requiredExtensionLevel = existingSnapshot.signatures.some(
        (signature) => signature.subFilter === "ETSI.CAdES.detached",
      ) ? 2 : 1;
      ensurePdf17DssExtension(catalog, resolve, this.library, requiredExtensionLevel);
    }
    const blocker = pdf.canSaveIncrementally();
    if (blocker !== null) throw new Error("LibPDF cannot safely append a document timestamp (" + blocker + ").");
    const pages = pdf.getPages();
    this.assertObjectAndPageLimits(pdf, pages.length);
    const page = pages[0];
    if (!page) throw new TypeError("A PDF document timestamp requires at least one page for its invisible widget.");
    const form = pdf.getOrCreateForm();
    if (form.getField(fieldName)) {
      throw new TypeError('PDF form field "' + fieldName + '" already exists; choose a unique document timestamp field name.');
    }
    const signatureField = form.createSignatureField(fieldName);
    const fieldDictionary = signatureField.getDict();
    const fieldReference = signatureField.getRef();
    if (!fieldReference) throw new TypeError("LibPDF did not create a reference for the document timestamp field.");

    const signatureDictionary = new this.library.PdfDict();
    signatureDictionary.set("Type", this.library.PdfName.of("DocTimeStamp"));
    signatureDictionary.set("Filter", this.library.PdfName.of("Adobe.PPKLite"));
    signatureDictionary.set("SubFilter", this.library.PdfName.of("ETSI.RFC3161"));
    signatureDictionary.set("ByteRange", new LibPdfRaw(new TextEncoder().encode(BYTE_RANGE_MARKER)));
    const contentsMarker = new Uint8Array(contentsCapacity);
    contentsMarker.fill(CONTENTS_MARKER_OCTET);
    signatureDictionary.set("Contents", this.library.PdfString.fromBytes(contentsMarker));
    fieldDictionary.set("V", pdf.context.registry.register(signatureDictionary));

    const widgetDictionary = new this.library.PdfDict();
    widgetDictionary.set("Type", this.library.PdfName.of("Annot"));
    widgetDictionary.set("Subtype", this.library.PdfName.of("Widget"));
    widgetDictionary.set("Parent", fieldReference);
    widgetDictionary.set("P", page.ref);
    widgetDictionary.set("F", this.library.PdfNumber.of(4));
    const rectangle = new this.library.PdfArray();
    rectangle.push(this.library.PdfNumber.of(0), this.library.PdfNumber.of(0),
      this.library.PdfNumber.of(0), this.library.PdfNumber.of(0));
    widgetDictionary.set("Rect", rectangle);
    const widget = signatureField.addWidget(widgetDictionary);
    if (!widget.ref) throw new TypeError("LibPDF did not register the invisible document timestamp widget.");
    let annotations = page.dict.getArray("Annots", resolve);
    if (!annotations) {
      annotations = new this.library.PdfArray();
      page.dict.set("Annots", annotations);
    }
    annotations.push(widget.ref);

    const appendedDocument = await pdf.save({ incremental: true });
    this.assertDocumentSize(appendedDocument);
    assertOriginalPrefixUnchanged(document, appendedDocument);
    const byteRangeMarker = new TextEncoder().encode(BYTE_RANGE_MARKER);
    const byteRangeMarkerOffset = findUniqueBytes(appendedDocument, byteRangeMarker, document.length);
    const contentsPayloadOffset = findUniqueHexContentsPayload(appendedDocument, contentsCapacity, document.length);
    const gap: PdfContentsGap = {
      start: contentsPayloadOffset - 1,
      end: contentsPayloadOffset + (contentsCapacity * 2) + 1,
    };
    const byteRange = createPdfByteRange(appendedDocument.length, gap);
    const byteRangeText = formatByteRange(byteRange);
    if (byteRangeText.length !== byteRangeMarker.length) {
      throw new RangeError("Document timestamp ByteRange offsets exceed the fixed-width placeholder.");
    }
    const preparedDocument = new Uint8Array(appendedDocument);
    preparedDocument.set(new TextEncoder().encode(byteRangeText), byteRangeMarkerOffset);
    validatePdfByteRange(byteRange, preparedDocument.length, gap);
    return Object.freeze({
      document: preparedDocument,
      byteRange,
      contentsOffset: gap.start,
      contentsCapacity,
      fieldName,
      revision: countPdfRevisions(preparedDocument),
    });
  }

  /** Embed a bare RFC 3161 TimeStampToken into the prepared document timestamp slot. */
  async embedDocumentTimeStamp(
    prepared: PreparedPdfDocumentTimeStamp,
    timeStampToken: Uint8Array,
  ): Promise<Uint8Array> {
    this.assertDocumentSize(prepared.document);
    if (!(timeStampToken instanceof Uint8Array) || timeStampToken.length === 0 ||
        timeStampToken.length > this.limits.maxContentsBytes) {
      throw new RangeError("RFC 3161 TimeStampToken is empty or exceeds the configured Contents limit.");
    }
    const derLength = getDerElementLength(timeStampToken);
    if (derLength !== timeStampToken.length) {
      throw new TypeError("RFC 3161 TimeStampToken must be one complete DER ContentInfo value without padding.");
    }
    const token = decodeCmsSignedData(timeStampToken, strictAsn1Codec);
    if (token.version !== 3 || token.encapContentInfo.contentType !== RFC3161_OIDS.contentTypeTstInfo ||
        token.encapContentInfo.content === undefined || token.signerInfos.length !== 1) {
      throw new TypeError("PDF /DocTimeStamp Contents must contain one RFC 3161 TimeStampToken with id-ct-TSTInfo.");
    }
    const gap: PdfContentsGap = {
      start: prepared.contentsOffset,
      end: prepared.contentsOffset + (prepared.contentsCapacity * 2) + 2,
    };
    validatePdfByteRange(prepared.byteRange, prepared.document.length, gap);
    extractPdfSignedBytes(prepared.document, prepared.byteRange, prepared.document.length, gap);
    return embedPdfContents(prepared.document, gap, timeStampToken);
  }

  /**
   * Append certificate and revocation evidence as a DSS-only incremental update.
   * PDF 1.x documents use document-wide DSS arrays without VRI; PDF 2.0 may
   * additionally receive a VRI entry for the signature.
   */
  async appendDssValidationData(
    document: Uint8Array,
    signatureFieldName: string,
    data: PdfDssValidationData,
  ): Promise<Uint8Array> {
    this.assertDocumentSize(document);
    validateDssInput(data, this.limits.maxContentsBytes, MAX_DSS_VALIDATION_TOTAL_BYTES);
    const pdf = await this.load(document);
    if (pdf.isEncrypted) {
      throw new Error("DSS updates for encrypted PDFs require an explicit decryption workflow.");
    }
    const blocker = pdf.canSaveIncrementally();
    if (blocker !== null) {
      throw new Error("LibPDF cannot safely append a DSS revision (" + blocker + ").");
    }
    this.assertObjectAndPageLimits(pdf, pdf.getPages().length);
    const snapshot = this.inspectLoaded(document, pdf);
    const signature = [
      ...snapshot.signatures,
      ...(snapshot.documentTimeStamps ?? []),
    ].find((item) => item.fieldName === signatureFieldName);
    if (!signature) {
      throw new TypeError('No supported PDF signature exists for field "' + signatureFieldName + '".');
    }

    const catalog = pdf.context.catalog.getDict();
    const resolve = (reference: LibPdfReference): LibPdfObject | null =>
      pdf.getObject(reference);
    const effectivePdfVersion = catalog.getName("Version", resolve)?.value ?? snapshot.pdfVersion;
    if (effectivePdfVersion !== "1.7" && !isPdf20(effectivePdfVersion)) {
      throw new TypeError("PAdES DSS augmentation currently supports PDF 1.7 and PDF 2.0 documents only.");
    }
    if (!isPdf20(effectivePdfVersion)) {
      ensurePdf17DssExtension(catalog, resolve, this.library);
    }
    let dss = catalog.getDict("DSS", resolve);
    if (!dss) {
      dss = new this.library.PdfDict();
      dss.set("Type", this.library.PdfName.of("DSS"));
      catalog.set("DSS", pdf.context.registry.register(dss));
    } else {
      const existingType = dss.getName("Type", resolve)?.value;
      if (existingType !== undefined && existingType !== "DSS") {
        throw new TypeError("PDF catalog DSS entry has an invalid Type.");
      }
      dss.set("Type", this.library.PdfName.of("DSS"));
    }

    const addToGlobal = (
      key: "Certs" | "OCSPs" | "CRLs",
      values: readonly Uint8Array[],
    ): LibPdfReference[] => {
      if (values.length === 0) return [];
      let array = dss!.getArray(key, resolve);
      if (!array) {
        array = new this.library.PdfArray();
        dss!.set(key, array);
      }
      const refs: LibPdfReference[] = [];
      for (const value of values) {
        const expectedHash = sha256Hex(value);
        let match: LibPdfReference | undefined;
        for (let index = 0; index < array.length; index += 1) {
          const referenceValue = array.at(index);
          const streamValue = array.at(index, resolve);
          if (!referenceValue || !isLibPdfReference(referenceValue) ||
              !streamValue || !isLibPdfStream(streamValue)) {
            throw new TypeError("DSS " + key + " entries must be indirect stream references.");
          }
          if (sha256Hex(streamValue.getDecodedData()) === expectedHash) {
            match = referenceValue;
            break;
          }
        }
        if (!match) {
          const stream = this.library.PdfStream.fromDict({}, new Uint8Array(value));
          match = pdf.context.registry.register(stream);
          array.push(match);
        }
        refs.push(match);
      }
      return refs;
    };

    const certRefs = addToGlobal("Certs", data.certificates);
    const ocspRefs = addToGlobal("OCSPs", data.ocspResponses);
    const crlRefs = addToGlobal("CRLs", data.crls);

    // VRI is discouraged for ISO 32000-1/PDF 1.x and optional for PDF 2.0.
    if (isPdf20(effectivePdfVersion)) {
      let vri = dss.getDict("VRI", resolve);
      if (!vri) {
        vri = new this.library.PdfDict();
        dss.set("VRI", vri);
      }
      const key = signatureVriKey(document, signature);
      let entry = vri.getDict(key, resolve);
      if (!entry) {
        entry = new this.library.PdfDict();
        entry.set("Type", this.library.PdfName.of("VRI"));
        vri.set(key, entry);
      }
      appendUniqueReferences(entry, "Cert", certRefs, this.library, resolve);
      appendUniqueReferences(entry, "OCSP", ocspRefs, this.library, resolve);
      appendUniqueReferences(entry, "CRL", crlRefs, this.library, resolve);
    }

    const updated = await pdf.save({ incremental: true });
    this.assertDocumentSize(updated);
    assertOriginalPrefixUnchanged(document, updated);
    return new Uint8Array(updated);
  }

  /** Read a signature's VRI material when present, otherwise the document-wide DSS. */
  async readDssValidationData(
    document: Uint8Array,
    signatureFieldName: string,
  ): Promise<PdfDssValidationData> {
    this.assertDocumentSize(document);
    const pdf = await this.load(document);
    if (pdf.isEncrypted) {
      throw new Error("DSS inspection for encrypted PDFs requires an explicit decryption workflow.");
    }
    this.assertObjectAndPageLimits(pdf, pdf.getPages().length);
    const snapshot = this.inspectLoaded(document, pdf);
    const signature = [
      ...snapshot.signatures,
      ...(snapshot.documentTimeStamps ?? []),
    ].find((item) => item.fieldName === signatureFieldName);
    if (!signature) {
      throw new TypeError('No supported PDF signature exists for field "' + signatureFieldName + '".');
    }
    const catalog = pdf.context.catalog.getDict();
    const resolve = (reference: LibPdfReference): LibPdfObject | null =>
      pdf.getObject(reference);
    const dss = catalog.getDict("DSS", resolve);
    if (!dss) {
      return Object.freeze({
        certificates: Object.freeze([]),
        ocspResponses: Object.freeze([]),
        crls: Object.freeze([]),
      });
    }
    const dssType = dss.getName("Type", resolve)?.value;
    if (dssType !== undefined && dssType !== "DSS") {
      throw new TypeError("PDF catalog DSS dictionary has an invalid Type.");
    }
    const globalBudget: DssReadBudget = { totalBytes: 0, totalItems: 0 };
    const globalCertificates = readDssStreamArray(dss, "Certs", resolve, this.limits.maxContentsBytes, globalBudget);
    const globalOcsp = readDssStreamArray(dss, "OCSPs", resolve, this.limits.maxContentsBytes, globalBudget);
    const globalCrls = readDssStreamArray(dss, "CRLs", resolve, this.limits.maxContentsBytes, globalBudget);
    const vri = dss.getDict("VRI", resolve);
    const entry = vri?.getDict(signatureVriKey(document, signature), resolve);
    if (!entry) {
      const result = Object.freeze({
        certificates: Object.freeze(globalCertificates),
        ocspResponses: Object.freeze(globalOcsp),
        crls: Object.freeze(globalCrls),
      });
      validateDssInput(result, this.limits.maxContentsBytes, MAX_DSS_VALIDATION_TOTAL_BYTES);
      return result;
    }
    const vriType = entry.getName("Type", resolve)?.value;
    if (vriType !== undefined && vriType !== "VRI") {
      throw new TypeError("PDF signature VRI dictionary has an invalid Type.");
    }
    const vriBudget: DssReadBudget = { totalBytes: 0, totalItems: 0 };
    const certificates = readDssStreamArray(entry, "Cert", resolve, this.limits.maxContentsBytes, vriBudget);
    const ocspResponses = readDssStreamArray(entry, "OCSP", resolve, this.limits.maxContentsBytes, vriBudget);
    const crls = readDssStreamArray(entry, "CRL", resolve, this.limits.maxContentsBytes, vriBudget);
    assertDssSubset(certificates, globalCertificates, "VRI Cert");
    assertDssSubset(ocspResponses, globalOcsp, "VRI OCSP");
    assertDssSubset(crls, globalCrls, "VRI CRL");
    const result = Object.freeze({
      certificates: Object.freeze(certificates),
      ocspResponses: Object.freeze(ocspResponses),
      crls: Object.freeze(crls),
    });
    validateDssInput(result, this.limits.maxContentsBytes, MAX_DSS_VALIDATION_TOTAL_BYTES);
    return result;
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
    let annotationCount = 0;
    const resolve = (reference: LibPdfReference): LibPdfObject | null =>
      pdf.getObject(reference);

    for (let index = 0; index < pages.length; index += 1) {
      const page = pages[index];
      if (!page) continue;
      pageIndices.set(page.ref.toString(), index);
      const annotations = page.dict.getArray("Annots", resolve);
      if (!annotations) continue;
      annotationCount += annotations.length;
      if (
        !Number.isSafeInteger(annotationCount) ||
        annotationCount > this.limits.maxIndirectObjects
      ) {
        throw new RangeError("PDF annotation count exceeds the configured object ceiling.");
      }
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
    const documentTimeStamps: PdfDocumentTimeStampSnapshot[] = [];

    for (const field of signatureFields) {
      if (
        typeof field.name !== "string" ||
        field.name.trim().length === 0 ||
        field.name.length > SECURITY_LIMITS.maxPdfFieldNameLength ||
        /[\u0000-\u001f\u007f]/.test(field.name)
      ) {
        throw new TypeError("PDF signature field name is empty, oversized, or contains control characters.");
      }
      const widgets = field.getWidgets();
      if (widgets.length > 64) {
        throw new RangeError("PDF signature field widget count exceeds the supported limit.");
      }
      const widget = widgets[0];
      if (widget) {
        const directPageIndex = widget.pageRef
          ? pageIndices.get(widget.pageRef.toString())
          : undefined;
        const annotationPageIndex = widget.ref
          ? annotationPageIndices.get(widget.ref.toString())
          : undefined;
        const pageIndex = directPageIndex ?? annotationPageIndex;
        const [left, bottom, right, top] = widget.rect;
        const hasVisibleBounds =
          widget.rect.every(Number.isFinite) && right > left && top > bottom;
        if (pageIndex !== undefined && hasVisibleBounds) {
          fields.push(createPdfSignatureFieldOptions({
            name: field.name,
            page: pageIndex,
            rect: widget.rect,
          }));
        }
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

      const cmsLength = getDerElementLength(contentBytes);
      assertZeroPadding(contentBytes, cmsLength);
      const signatureType = signatureDictionary.getName("Type", resolve)?.value;
      const subFilter = signatureDictionary.getName("SubFilter", resolve)?.value ?? "unknown";
      const signedRevision = document.subarray(0, revisionLength);
      const signatureRevision = countPdfRevisions(signedRevision);
      if (signatureRevision === 0 || !endsAtPdfRevisionBoundary(signedRevision)) {
        throw new TypeError('PDF signature "' + field.name + '" ByteRange does not terminate at the exact end of a recognized PDF revision.');
      }
      const cms = decodeCmsSignedData(contentBytes.subarray(0, cmsLength), strictAsn1Codec);
      if (signatureType === "DocTimeStamp") {
        if (subFilter !== "ETSI.RFC3161" || cms.version !== 3 ||
            cms.encapContentInfo.contentType !== RFC3161_OIDS.contentTypeTstInfo ||
            cms.encapContentInfo.content === undefined || cms.signerInfos.length !== 1) {
          throw new TypeError('PDF document timestamp "' + field.name + '" must contain one valid RFC 3161 TSTInfo token.');
        }
        documentTimeStamps.push(Object.freeze({
          fieldName: field.name,
          subFilter: "ETSI.RFC3161",
          byteRange,
          contents: new Uint8Array(contentBytes),
          revision: signatureRevision,
        }));
        continue;
      }

      const signerInfoCount = cms.signerInfos.length;
      const cmsValidation = validatePadesCmsStructure(cms);
      if (!cmsValidation.valid || signerInfoCount !== 1) {
        throw new TypeError(
          'PDF signature "' + field.name + '" does not satisfy the PAdES CMS structure policy: ' +
            cmsValidation.diagnostics.map((item) => item.code).join(", "),
        );
      }
      const fieldLock = readFieldLock(field.getDict(), signatureDictionary, pdf);
      const docMdpPermission = readDocMdpPermission(signatureDictionary, pdf);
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
      documentTimeStamps: Object.freeze(documentTimeStamps),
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

/** Load the installed LibPDF implementation and construct the MajikPAdES adapter. */
export async function createLibPdfBackend(
  limits: Partial<PdfBackendLimits> = {},
): Promise<LibPdfBackend> {
  return LibPdfBackend.create(limits);
}

/** Construct a structurally compatible raw PDF syntax object for ByteRange. */
class LibPdfRaw implements LibPdfRawObject {
  readonly type = "raw" as const;

  /** @param bytes Raw PDF syntax bytes to write without interpreting or changing them. */
  constructor(readonly bytes: Uint8Array) {}

  /** Write the stored raw syntax bytes. @param writer Destination PDF byte writer. */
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
    hasStaticMethod(value.PdfString, "fromString") &&
    hasStaticMethod(value.PdfStream, "fromDict");
}

function isLibPdfStream(value: LibPdfObject): value is LibPdfStream {
  return value.type === "stream" &&
    typeof Reflect.get(value, "getDecodedData") === "function";
}

function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function signatureVriKey(
  document: Uint8Array,
  signature: PdfSignatureSnapshot | PdfDocumentTimeStampSnapshot,
): string {
  const start = signature.byteRange[1];
  const end = signature.byteRange[2];
  if (start < 0 || end > document.length || end - start < 2 ||
      document[start] !== 0x3c || document[end - 1] !== 0x3e) {
    throw new TypeError("Signature ByteRange does not identify the complete hexadecimal Contents string.");
  }
  // ETSI EN 319 142-1 V1.3.1, 5.4.2.2: hash the actual complete hexadecimal
  // string bytes (excluding the PDF '<' and '>' delimiters), preserving case
  // and whitespace exactly as serialized in the signed revision.
  return createHash("sha1")
    .update(document.subarray(start + 1, end - 1))
    .digest("hex")
    .toUpperCase();
}

function ensurePdf17DssExtension(
  catalog: LibPdfDictionary,
  resolve: LibPdfResolver,
  library: LibPdfLibrary,
  requiredExtensionLevel: 1 | 2 = 1,
): void {
  let extensions = catalog.getDict("Extensions", resolve);
  if (!extensions) {
    extensions = new library.PdfDict();
    catalog.set("Extensions", extensions);
  }
  let esic = extensions.getDict("ESIC", resolve);
  if (!esic) {
    esic = new library.PdfDict();
    extensions.set("ESIC", esic);
  }
  const baseVersion = esic.getName("BaseVersion", resolve)?.value;
  if (baseVersion !== undefined && baseVersion !== "1.7") {
    throw new TypeError("Existing ESIC extension declaration uses an incompatible BaseVersion.");
  }
  const extensionLevel = esic.getNumber("ExtensionLevel", resolve)?.value ?? 0;
  if (!Number.isSafeInteger(extensionLevel) || extensionLevel < 0) {
    throw new TypeError("Existing ESIC extension level is invalid.");
  }
  if (requiredExtensionLevel !== 1 && requiredExtensionLevel !== 2) {
    throw new RangeError("Unsupported ETSI ESIC extension level.");
  }
  esic.set("BaseVersion", library.PdfName.of("1.7"));
  if (extensionLevel < requiredExtensionLevel) {
    esic.set("ExtensionLevel", library.PdfNumber.of(requiredExtensionLevel));
  }
}

function isPdf20(version: string): boolean {
  return version === "2.0" || version.startsWith("2.");
}

interface DssReadBudget {
  totalBytes: number;
  totalItems: number;
}

function validateDssInput(
  data: PdfDssValidationData,
  maxItemBytes: number,
  maxTotalBytes: number,
): void {
  if (
    !data ||
    !Array.isArray(data.certificates) ||
    !Array.isArray(data.ocspResponses) ||
    !Array.isArray(data.crls)
  ) {
    throw new TypeError("DSS validation data must contain certificate, OCSP, and CRL arrays.");
  }
  const budget: DssReadBudget = { totalBytes: 0, totalItems: 0 };
  const validateCollection = (
    name: string,
    values: readonly Uint8Array[],
  ): void => {
    if (values.length > SECURITY_LIMITS.maxDssItemsPerKind) {
      throw new RangeError("DSS " + name + " count exceeds the supported item limit.");
    }
    for (const value of values) {
      if (
        !(value instanceof Uint8Array) ||
        value.length === 0 ||
        value.length > maxItemBytes
      ) {
        throw new RangeError("DSS " + name + " must be non-empty DER bytes within the configured item limit.");
      }
      budget.totalItems += 1;
      budget.totalBytes += value.byteLength;
      if (
        !Number.isSafeInteger(budget.totalItems) ||
        budget.totalItems > SECURITY_LIMITS.maxCollectionItems ||
        !Number.isSafeInteger(budget.totalBytes) ||
        budget.totalBytes > maxTotalBytes
      ) {
        throw new RangeError("DSS validation data exceeds the configured aggregate count or byte limit.");
      }
      try {
        const decoded = strictAsn1Codec.decodeDer(value, DEFAULT_ASN1_LIMITS);
        if (
          decoded.tagClass !== 0 ||
          decoded.tagNumber !== 16 ||
          !decoded.constructed
        ) {
          throw new TypeError("Expected an ASN.1 SEQUENCE.");
        }
      } catch (error: unknown) {
        throw new TypeError("DSS " + name + " must be a single well-formed DER value.", { cause: error });
      }
    }
  };
  validateCollection("certificate", data.certificates);
  validateCollection("OCSP response", data.ocspResponses);
  validateCollection("CRL", data.crls);
}

function readDssStreamArray(
  dictionary: LibPdfDictionary,
  key: string,
  resolve: LibPdfResolver,
  maxItemBytes: number,
  budget: DssReadBudget,
): Uint8Array[] {
  const array = dictionary.getArray(key, resolve);
  if (!array) return [];
  if (array.length === 0) {
    throw new TypeError("DSS " + key + " arrays, when present, must not be empty.");
  }
  if (array.length > SECURITY_LIMITS.maxDssItemsPerKind) {
    throw new RangeError("DSS " + key + " array exceeds the supported item limit.");
  }
  const values: Uint8Array[] = [];
  for (let index = 0; index < array.length; index += 1) {
    const reference = array.at(index);
    const stream = array.at(index, resolve);
    if (
      !reference ||
      !isLibPdfReference(reference) ||
      !stream ||
      !isLibPdfStream(stream)
    ) {
      throw new TypeError("DSS " + key + " values must be indirect stream references.");
    }
    const bytes = stream.getDecodedData();
    if (
      !(bytes instanceof Uint8Array) ||
      bytes.length === 0 ||
      bytes.length > maxItemBytes
    ) {
      throw new RangeError("DSS " + key + " stream is empty or exceeds the configured size limit.");
    }
    budget.totalItems += 1;
    budget.totalBytes += bytes.byteLength;
    if (
      !Number.isSafeInteger(budget.totalItems) ||
      budget.totalItems > SECURITY_LIMITS.maxCollectionItems ||
      !Number.isSafeInteger(budget.totalBytes) ||
      budget.totalBytes > MAX_DSS_VALIDATION_TOTAL_BYTES
    ) {
      throw new RangeError("DSS streams exceed the aggregate item-count or byte limit.");
    }
    values.push(new Uint8Array(bytes));
  }
  return values;
}

function assertDssSubset(
  subset: readonly Uint8Array[],
  superset: readonly Uint8Array[],
  description: string,
): void {
  const allowed = new Set(superset.map(sha256Hex));
  for (const value of subset) {
    if (!allowed.has(sha256Hex(value))) {
      throw new TypeError(description + " references validation data that is absent from the global DSS array.");
    }
  }
}

function appendUniqueReferences(
  dictionary: LibPdfDictionary,
  key: "Cert" | "OCSP" | "CRL",
  references: readonly LibPdfReference[],
  library: LibPdfLibrary,
  resolve: LibPdfResolver,
): void {
  if (references.length === 0) return;
  let array = dictionary.getArray(key, resolve);
  if (!array) {
    array = new library.PdfArray();
    dictionary.set(key, array);
  }
  const present = new Set<string>();
  for (let index = 0; index < array.length; index += 1) {
    const existing = array.at(index);
    if (!existing || !isLibPdfReference(existing)) {
      throw new TypeError("VRI " + key + " values must be indirect references.");
    }
    present.add(existing.toString());
  }
  for (const reference of references) {
    if (!present.has(reference.toString())) {
      array.push(reference);
      present.add(reference.toString());
    }
  }
}

function normalizeLimits(input: Partial<PdfBackendLimits>): PdfBackendLimits {
  if (typeof input !== "object" || input === null || Array.isArray(input)) {
    throw new TypeError("PDF backend limits must be a plain object.");
  }
  let prototype: object | null;
  let descriptors: PropertyDescriptorMap;
  try {
    prototype = Object.getPrototypeOf(input) as object | null;
    descriptors = Object.getOwnPropertyDescriptors(input);
  } catch (error: unknown) {
    throw new TypeError("PDF backend limits could not be inspected safely.", { cause: error });
  }
  if (prototype !== Object.prototype && prototype !== null) {
    throw new TypeError("PDF backend limits must be a plain object.");
  }
  const allowedKeys = new Set<keyof PdfBackendLimits>([
    "maxDocumentBytes",
    "maxIndirectObjects",
    "maxPages",
    "maxSignatures",
    "maxContentsBytes",
  ]);
  const overrides: Partial<PdfBackendLimits> = {};
  for (const key of Reflect.ownKeys(descriptors)) {
    if (typeof key !== "string" || !allowedKeys.has(key as keyof PdfBackendLimits)) {
      throw new TypeError("PDF backend limits contain an unsupported property.");
    }
    const descriptor = descriptors[key];
    if (!descriptor || !("value" in descriptor) || typeof descriptor.value !== "number") {
      throw new TypeError("PDF backend limits must use numeric data properties.");
    }
    Object.assign(overrides, { [key]: descriptor.value });
  }
  const limits = Object.freeze({ ...DEFAULT_PDF_BACKEND_LIMITS, ...overrides });
  validateLimits(limits);
  return limits;
}

function validateLimits(limits: PdfBackendLimits): void {
  const maximums: Readonly<Record<keyof PdfBackendLimits, number>> = Object.freeze({
    maxDocumentBytes: SECURITY_LIMITS.maxPdfDocumentBytes,
    maxIndirectObjects: SECURITY_LIMITS.maxPdfIndirectObjects,
    maxPages: SECURITY_LIMITS.maxPdfPages,
    maxSignatures: SECURITY_LIMITS.maxPdfSignatures,
    maxContentsBytes: SECURITY_LIMITS.maxPdfContentsBytes,
  });
  for (const name of Object.keys(maximums) as (keyof PdfBackendLimits)[]) {
    const value = limits[name];
    const maximum = maximums[name];
    if (!Number.isSafeInteger(value) || value <= 0 || value > maximum) {
      throw new RangeError(
        "PDF backend limit " + name + " must be a positive safe integer not exceeding " + maximum + ".",
      );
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
    if (!item || !isLibPdfNumber(item)) {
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
  if (references.length > 64) {
    throw new RangeError("PDF signature Reference array exceeds the supported limit.");
  }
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
    if (fieldsArray.length > SECURITY_LIMITS.maxDssItemsPerKind) {
      throw new RangeError("PDF FieldMDP Fields array exceeds the supported item limit.");
    }
    for (let index = 0; index < fieldsArray.length; index += 1) {
      const value = fieldsArray.at(index, resolve);
      if (!value || !isLibPdfString(value)) {
        throw new TypeError("PDF FieldMDP Fields array contains a non-string value.");
      }
      const text = value.asString();
      if (
        text.length === 0 ||
        text.length > SECURITY_LIMITS.maxPdfFieldNameLength ||
        /[\u0000-\u001f\u007f]/.test(text)
      ) {
        throw new TypeError("PDF FieldMDP Fields array contains an invalid or oversized field name.");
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

function assertZeroPadding(contents: Uint8Array, derLength: number): void {
  for (let index = derLength; index < contents.length; index += 1) {
    if (contents[index] !== 0) {
      throw new TypeError("PDF signature Contents padding must consist only of zero octets.");
    }
  }
}

function decodePdfContentsToken(document: Uint8Array, gap: PdfContentsGap): Uint8Array {
  if (gap.start < 0 || gap.end > document.length || gap.end - gap.start < 2 ||
      document[gap.start]! !== 0x3c || document[gap.end - 1]! !== 0x3e) {
    throw new TypeError("PDF ByteRange gap does not span a complete hexadecimal Contents token.");
  }
  const maxOctets = Math.floor((gap.end - gap.start - 2) / 2);
  const octets = new Uint8Array(maxOctets);
  let octetOffset = 0;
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
      if (octetOffset >= octets.length) {
        throw new RangeError("PDF Contents token exceeds its calculated byte capacity.");
      }
      octets[octetOffset++] = (highNibble << 4) | nibble;
      highNibble = undefined;
    }
  }
  if (highNibble !== undefined) {
    throw new TypeError("PDF Contents token contains an odd number of hexadecimal digits.");
  }
  return octets.subarray(0, octetOffset);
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
  if (needle.length === 0) throw new TypeError("PDF signature placeholder marker cannot be empty.");
  const prefix = new Uint32Array(needle.length);
  for (let index = 1, matched = 0; index < needle.length; index += 1) {
    while (matched > 0 && needle[index] !== needle[matched]) {
      matched = prefix[matched - 1]!;
    }
    if (needle[index] === needle[matched]) matched += 1;
    prefix[index] = matched;
  }

  let found = -1;
  for (let offset = Math.max(0, startOffset), matched = 0; offset < document.length; offset += 1) {
    const value = document[offset]!;
    while (matched > 0 && value !== needle[matched]) {
      matched = prefix[matched - 1]!;
    }
    if (value === needle[matched]) matched += 1;
    if (matched === needle.length) {
      const candidate = offset - needle.length + 1;
      if (found !== -1) {
        throw new TypeError("PDF signature placeholder marker is not unique in the appended revision.");
      }
      found = candidate;
      matched = prefix[matched - 1]!;
    }
  }
  if (found === -1) {
    throw new TypeError("PDF signature placeholder marker was not found in the appended revision.");
  }
  return found;
}

/**
 * Locate the fixed hexadecimal placeholder without building a second
 * multi-megabyte marker string or performing a quadratic substring search.
 */
function findUniqueHexContentsPayload(
  document: Uint8Array,
  contentsCapacity: number,
  startOffset: number,
): number {
  const requiredHexDigits = contentsCapacity * 2;
  if (!Number.isSafeInteger(contentsCapacity) || contentsCapacity <= 0 ||
      !Number.isSafeInteger(requiredHexDigits)) {
    throw new RangeError("PDF Contents capacity must be a positive safe integer within the supported offset range.");
  }
  let openingOffset = -1;
  let matchedDigits = 0;
  let foundPayloadOffset = -1;

  for (let offset = Math.max(0, startOffset); offset < document.length; offset += 1) {
    const value = document[offset]!;
    if (openingOffset === -1) {
      if (value === 0x3c) {
        openingOffset = offset;
        matchedDigits = 0;
      }
      continue;
    }

    const expected = (matchedDigits & 1) === 0 ? 0x41 : 0x35;
    if (matchedDigits < requiredHexDigits && value === expected) {
      matchedDigits += 1;
      continue;
    }

    if (matchedDigits === requiredHexDigits && value === 0x3e) {
      if (foundPayloadOffset !== -1) {
        throw new TypeError("PDF Contents placeholder marker is not unique in the appended revision.");
      }
      foundPayloadOffset = openingOffset + 1;
      openingOffset = -1;
      matchedDigits = 0;
      continue;
    }

    openingOffset = value === 0x3c ? offset : -1;
    matchedDigits = 0;
  }

  if (foundPayloadOffset === -1) {
    throw new TypeError("PDF Contents placeholder marker was not found in the appended revision.");
  }
  return foundPayloadOffset;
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

function endsAtPdfRevisionBoundary(revision: Uint8Array): boolean {
  let end = revision.length;
  while (end > 0 && isPdfWhitespace(revision[end - 1]!)) end -= 1;
  const eof = new TextEncoder().encode("%%EOF");
  if (end < eof.length) return false;
  const offset = end - eof.length;
  for (let index = 0; index < eof.length; index += 1) {
    if (revision[offset + index] !== eof[index]) return false;
  }
  if (offset > 0 && revision[offset - 1] !== 0x0a && revision[offset - 1] !== 0x0d) return false;
  return hasStartXrefBefore(revision, offset);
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

/** Create the signing input using only the two ByteRange-covered segments. */
export function getPreparedPdfSignatureInput(prepared: PreparedPdfSignature): Uint8Array {
  const gap: PdfContentsGap = {
    start: prepared.contentsOffset,
    end: prepared.contentsOffset + prepared.contentsCapacity * 2 + 2,
  };
  return extractPdfSignedBytes(prepared.document, prepared.byteRange, prepared.document.length, gap);
}


// Freeze the adapter surface so shared instances cannot be hijacked through prototype mutation.
Object.freeze(LibPdfBackend.prototype);
Object.freeze(LibPdfBackend);
