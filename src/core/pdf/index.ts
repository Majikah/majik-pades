export type { PdfBackend } from "./pdf-backend.js";
export type {
  PdfDocumentSnapshot,
  PdfDocumentTimeStampSnapshot,
  PdfSignatureSnapshot,
  PdfSignatureFieldOptions,
  PdfFieldLock,
  PdfBackendLimits,
  PreparedPdfSignature,
  PreparedPdfDocumentTimeStamp,
  PdfDssValidationData,
} from "./types.js";
export { DEFAULT_PDF_BACKEND_LIMITS } from "./types.js";
export {
  createPdfByteRange,
  validatePdfByteRange,
  extractPdfSignedBytes,
  embedPdfContents,
  snapshotPreparedPdfSignature,
} from "./byte-range.js";
export type { PdfByteRange, PdfContentsGap } from "./byte-range.js";
