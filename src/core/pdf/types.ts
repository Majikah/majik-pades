/** Signature-field placement and optional descriptive information. */
export interface PdfSignatureFieldOptions {
  readonly name: string;
  readonly page: number;
  readonly rect: readonly [number, number, number, number];
  readonly reason?: string;
  readonly location?: string;
  readonly contactInfo?: string;
}
/** FieldMDP lock policy declared by a signature field. */
export interface PdfFieldLock {
  readonly action: "All" | "Include" | "Exclude";
  readonly fields: readonly string[];
}

/** One PDF signature dictionary in a parsed revision. */
export interface PdfSignatureSnapshot {
  readonly fieldName: string;
  readonly subFilter: string;
  readonly byteRange: readonly [number, number, number, number];
  readonly contents: Uint8Array;
  readonly signerInfoCount: number;
  readonly revision: number;
  readonly fieldLock?: PdfFieldLock;
  readonly docMdpPermission?: 1 | 2 | 3;
}

/** Explicit parser and allocation limits for PDF inspection/signature preparation. */
export interface PdfBackendLimits {
  readonly maxDocumentBytes: number;
  readonly maxIndirectObjects: number;
  readonly maxPages: number;
  readonly maxSignatures: number;
  readonly maxContentsBytes: number;
}

/** Default conservative limits for the optional PDF adapter. */
export const DEFAULT_PDF_BACKEND_LIMITS: PdfBackendLimits = Object.freeze({
  maxDocumentBytes: 64 * 1024 * 1024,
  maxIndirectObjects: 100_000,
  maxPages: 10_000,
  maxSignatures: 256,
  maxContentsBytes: 16 * 1024 * 1024,
});
/** Bounded structural view of a PDF document. */
export interface PdfDocumentSnapshot {
  readonly pdfVersion: string;
  readonly byteLength: number;
  /** Number of recognized startxref/%%EOF trailer pairs; this is not full /Prev-chain validation. */
  readonly revisionCount: number;
  readonly encrypted: boolean;
  readonly signatures: readonly PdfSignatureSnapshot[];
  /** RFC 3161 document timestamps are distinct from CMS signer signatures. */
  readonly documentTimeStamps?: readonly PdfDocumentTimeStampSnapshot[];
  readonly fields: readonly PdfSignatureFieldOptions[];
}

/** One RFC 3161 PDF document timestamp signature dictionary. */
export interface PdfDocumentTimeStampSnapshot {
  readonly fieldName: string;
  readonly subFilter: "ETSI.RFC3161";
  readonly byteRange: readonly [number, number, number, number];
  /** DER TimeStampToken inside the PDF Contents hex string (including zero padding). */
  readonly contents: Uint8Array;
  /** One-based PDF revision at which this document timestamp was created. */
  readonly revision: number;
}

/** Prepared append-only PDF revision containing a /DocTimeStamp dictionary. */
export type PreparedPdfDocumentTimeStamp = PreparedPdfSignature;
/**
 * Append-only PDF revision with a reserved Contents placeholder.
 * contentsOffset identifies the opening '<' byte of the full hexadecimal token.
 */
export interface PreparedPdfSignature {
  readonly document: Uint8Array;
  readonly byteRange: readonly [number, number, number, number];
  readonly contentsOffset: number;
  readonly contentsCapacity: number;
  readonly fieldName: string;
  readonly revision: number;
}


/** DER validation material stored in a PDF Document Security Store. */
export interface PdfDssValidationData {
  readonly certificates: readonly Uint8Array[];
  readonly ocspResponses: readonly Uint8Array[];
  readonly crls: readonly Uint8Array[];
}
