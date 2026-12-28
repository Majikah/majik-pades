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
}
