import type {
  PdfDocumentSnapshot,
  PdfSignatureFieldOptions,
  PdfSignatureSnapshot,
} from "../pdf/types.js";

/** Compact immutable summary of a PDF snapshot already produced by a backend. */
export interface PAdESDocumentInspection {
  readonly pdfVersion: string;
  readonly byteLength: number;
  readonly revisionCount: number;
  readonly encrypted: boolean;
  readonly signatureCount: number;
  readonly documentTimestampCount: number;
  readonly signatureFieldNames: readonly string[];
  readonly emptySignatureFieldNames: readonly string[];
}

/**
 * Summarize a parsed document snapshot without reading files, parsing bytes,
 * discovering trust, consulting the network, or mutating the snapshot.
 */
export function inspectPAdESDocumentSnapshot(
  snapshot: PdfDocumentSnapshot,
): PAdESDocumentInspection {
  if (
    typeof snapshot !== "object" ||
    snapshot === null ||
    !Number.isSafeInteger(snapshot.byteLength) ||
    snapshot.byteLength < 0 ||
    !Number.isSafeInteger(snapshot.revisionCount) ||
    snapshot.revisionCount < 0 ||
    !Array.isArray(snapshot.signatures) ||
    !Array.isArray(snapshot.fields)
  ) {
    throw new TypeError("A valid parsed PDF document snapshot is required.");
  }
  const signedFields: ReadonlySet<string> = new Set<string>(
    snapshot.signatures.map((item: PdfSignatureSnapshot): string => item.fieldName),
  );
  return Object.freeze({
    pdfVersion: snapshot.pdfVersion,
    byteLength: snapshot.byteLength,
    revisionCount: snapshot.revisionCount,
    encrypted: snapshot.encrypted,
    signatureCount: snapshot.signatures.length,
    documentTimestampCount: snapshot.documentTimeStamps?.length ?? 0,
    signatureFieldNames: Object.freeze(
      snapshot.signatures.map((item: PdfSignatureSnapshot): string => item.fieldName),
    ),
    emptySignatureFieldNames: Object.freeze(
      snapshot.fields
        .map((field: PdfSignatureFieldOptions): string => field.name)
        .filter((name: string): boolean => !signedFields.has(name)),
    ),
  });
}
