/** Signature-field placement and optional descriptive information. */
export interface PdfSignatureFieldOptions {
  readonly name: string;
  readonly page: number;
  readonly rect: readonly [number, number, number, number];
  readonly reason?: string;
  readonly location?: string;
  readonly contactInfo?: string;
}
/** One PDF signature dictionary in a parsed revision. */
export interface PdfSignatureSnapshot {
  readonly fieldName: string;
  readonly subFilter: string;
  readonly byteRange: readonly [number, number, number, number];
  readonly contents: Uint8Array;
  readonly signerInfoCount: number;
  readonly revision: number;
}
/** Bounded structural view of a PDF document. */
export interface PdfDocumentSnapshot {
  readonly pdfVersion: string;
  readonly byteLength: number;
  readonly revisionCount: number;
  readonly encrypted: boolean;
  readonly signatures: readonly PdfSignatureSnapshot[];
  readonly fields: readonly PdfSignatureFieldOptions[];
}
/** Append-only PDF revision with a reserved Contents placeholder. */
export interface PreparedPdfSignature {
  readonly document: Uint8Array;
  readonly byteRange: readonly [number, number, number, number];
  readonly contentsOffset: number;
  readonly contentsCapacity: number;
  readonly fieldName: string;
  readonly revision: number;
}
