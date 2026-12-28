import type { SigningKeyReference } from "../crypto/key-provider.js";
import type { PdfSignatureFieldOptions } from "../pdf/types.js";
/** Validate and create an immutable non-secret key reference. */
export function createSigningKeyReference(
  id: string,
  keyId: string,
): SigningKeyReference {
  if (typeof id !== "string" || id.trim().length === 0)
    throw new TypeError("Signing key reference id must be non-empty.");
  if (typeof keyId !== "string" || keyId.trim().length === 0)
    throw new TypeError("Signing key identifier must be non-empty.");
  return Object.freeze({ id, keyId });
}
/**
 * Validate an untrusted value as a PDF signature rectangle.
 *
 * Array.isArray alone narrows to any[]; this predicate verifies each element
 * and restores the exact four-number tuple type before it reaches the caller.
 */
function isPdfSignatureRect(
  value: unknown,
): value is readonly [number, number, number, number] {
  if (!Array.isArray(value) || value.length !== 4) return false;
  return value.every(
    (coordinate: unknown): coordinate is number =>
      typeof coordinate === "number" && Number.isFinite(coordinate),
  );
}

/** Validate and snapshot an immutable visible-signature field specification. */
export function createPdfSignatureFieldOptions(
  input: PdfSignatureFieldOptions,
): PdfSignatureFieldOptions {
  if (!input || typeof input !== "object")
    throw new TypeError("Signature field options are required.");
  if (typeof input.name !== "string" || input.name.trim().length === 0)
    throw new TypeError("Signature field name must be non-empty.");
  if (!Number.isSafeInteger(input.page) || input.page < 0)
    throw new RangeError(
      "Signature field page must be a non-negative integer.",
    );
  if (!isPdfSignatureRect(input.rect))
    throw new TypeError(
      "Signature field rect must contain four finite coordinates.",
    );
  const [x1, y1, x2, y2] = input.rect;
  if (x2 <= x1 || y2 <= y1)
    throw new RangeError(
      "Signature field rect must have positive width and height.",
    );
  for (const [name, value] of [
    ["reason", input.reason],
    ["location", input.location],
    ["contactInfo", input.contactInfo],
  ] as const) {
    if (value !== undefined && typeof value !== "string")
      throw new TypeError(name + " must be a string when provided.");
  }
  return Object.freeze({
    ...input,
    rect: Object.freeze([x1, y1, x2, y2] as const),
  });
}
