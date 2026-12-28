import type {
  PdfDocumentSnapshot,
  PdfSignatureFieldOptions,
  PreparedPdfSignature,
} from "./types.js";
/** PDF parser/writer boundary; implementations must preserve all previous signed revisions byte-for-byte. */
export interface PdfBackend {
  /** Inspect a PDF and its revisions/signature fields under explicit resource limits. */
  inspect(document: Uint8Array): Promise<PdfDocumentSnapshot>;
  /** Prepare an incremental revision with a fixed-size Contents placeholder. */
  prepareIncrementalSignature(
    document: Uint8Array,
    field: PdfSignatureFieldOptions,
    contentsCapacity: number,
  ): Promise<PreparedPdfSignature>;
  /** Embed DER-encoded CMS SignedData into the prepared Contents placeholder. */
  embedSignature(
    prepared: PreparedPdfSignature,
    cmsSignedData: Uint8Array,
  ): Promise<Uint8Array>;
  /** Append DER validation data in a later PDF revision without rewriting signed bytes. */
  appendDssValidationData?(
    document: Uint8Array,
    signatureFieldName: string,
    data: import("./types.js").PdfDssValidationData,
  ): Promise<Uint8Array>;
  /** Read the DSS validation material applicable to a signature. */
  readDssValidationData?(
    document: Uint8Array,
    signatureFieldName: string,
  ): Promise<import("./types.js").PdfDssValidationData>;
  /** Prepare an invisible /DocTimeStamp signature dictionary in a new revision. */
  prepareDocumentTimeStamp?(
    document: Uint8Array,
    fieldName: string,
    contentsCapacity: number,
  ): Promise<import("./types.js").PreparedPdfDocumentTimeStamp>;
  /** Embed a bare DER RFC 3161 TimeStampToken into a prepared /DocTimeStamp Contents slot. */
  embedDocumentTimeStamp?(
    prepared: import("./types.js").PreparedPdfDocumentTimeStamp,
    timeStampToken: Uint8Array,
  ): Promise<Uint8Array>;
}
