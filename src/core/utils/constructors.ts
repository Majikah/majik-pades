import type { SigningKeyReference } from "../crypto/key-provider.js";
import type { PdfSignatureFieldOptions } from "../pdf/types.js";
import { SECURITY_LIMITS } from "../security/limits.js";
import { readPlainDataRecord, readDenseDataArray } from "../security/untrusted-input.js";

/** Validate and create an immutable non-secret key reference. */
export function createSigningKeyReference(
  id: string,
  keyId: string,
): SigningKeyReference {
  if (
    typeof id !== "string" ||
    id.trim().length === 0 ||
    id.length > 256 ||
    /[\u0000-\u001f\u007f]/.test(id)
  ) {
    throw new TypeError("Signing key reference id must be a bounded non-empty string.");
  }
  if (
    typeof keyId !== "string" ||
    keyId.trim().length === 0 ||
    keyId.length > 128 ||
    /[\u0000-\u001f\u007f]/.test(keyId)
  ) {
    throw new TypeError("Signing key identifier must be a bounded non-empty string.");
  }
  return Object.freeze({ id, keyId });
}

/** Read only own data properties from a plain input record; never invoke getters. */
/** Validate a dense four-number rectangle without invoking array accessors. */
function readPdfSignatureRect(
  value: unknown,
): readonly [number, number, number, number] {
  const values = readDenseDataArray(value, "Signature field rect", 4, true);
  if (!values || values.length !== 4) {
    throw new TypeError("Signature field rect must contain exactly four finite coordinates.");
  }
  const coordinates: number[] = [];
  for (const coordinate of values) {
    if (typeof coordinate !== "number" || !Number.isFinite(coordinate)) {
      throw new TypeError("Signature field rect must contain four finite coordinates.");
    }
    if (Math.abs(coordinate) > SECURITY_LIMITS.maxPdfCoordinateMagnitude) {
      throw new TypeError("Signature field rect must use bounded coordinates.");
    }
    coordinates.push(coordinate);
  }
  return Object.freeze([
    coordinates[0]!,
    coordinates[1]!,
    coordinates[2]!,
    coordinates[3]!,
  ] as const);
}

/** Validate and snapshot an immutable visible-signature field specification. */
export function createPdfSignatureFieldOptions(
  input: PdfSignatureFieldOptions,
): PdfSignatureFieldOptions {
  const values = readPlainDataRecord(input, [
    "name",
    "page",
    "rect",
    "reason",
    "location",
    "contactInfo",
  ], "PDF signature field options");
  const name = values.name;
  const page = values.page;
  if (
    typeof name !== "string" ||
    name.trim().length === 0 ||
    name.length > SECURITY_LIMITS.maxPdfFieldNameLength ||
    /[\u0000-\u001f\u007f]/.test(name)
  ) {
    throw new TypeError("Signature field name must be a bounded non-empty string without control characters.");
  }
  if (
    typeof page !== "number" ||
    !Number.isSafeInteger(page) ||
    page < 0 ||
    page >= SECURITY_LIMITS.maxPdfPages
  ) {
    throw new RangeError("Signature field page must be within the supported page-index limit.");
  }
  const rect = readPdfSignatureRect(values.rect);
  const [x1, y1, x2, y2] = rect;
  if (x2 <= x1 || y2 <= y1) {
    throw new RangeError("Signature field rect must have positive width and height.");
  }

  const optional: Record<string, string> = Object.create(null) as Record<string, string>;
  for (const key of ["reason", "location", "contactInfo"] as const) {
    const value = values[key];
    if (value === undefined) continue;
    if (
      typeof value !== "string" ||
      value.length > SECURITY_LIMITS.maxPdfFieldTextLength ||
      /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(value)
    ) {
      throw new TypeError(key + " must be a bounded string without unsafe control characters.");
    }
    optional[key] = value;
  }

  return Object.freeze({
    name,
    page,
    rect,
    ...(optional.reason === undefined ? {} : { reason: optional.reason }),
    ...(optional.location === undefined ? {} : { location: optional.location }),
    ...(optional.contactInfo === undefined ? {} : { contactInfo: optional.contactInfo }),
  });
}
