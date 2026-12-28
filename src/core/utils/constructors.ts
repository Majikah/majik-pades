import type { SigningKeyReference } from "../crypto/key-provider.js";
import type { PdfSignatureFieldOptions } from "../pdf/types.js";
import type { PAdESBaselineSignOptions, PAdESSignOptions } from "../../protocol/v1/types.js";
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

/** Validate a dense four-number rectangle without invoking array accessors. */
function readPdfSignatureRect(
  value: unknown,
): readonly [number, number, number, number] {
  let values: readonly unknown[] | undefined;
  try {
    values = readDenseDataArray(value, "Signature field rect", 4, true);
  } catch (error: unknown) {
    // Keep the field-specific contract clear when an oversized array has more
    // than the four permitted coordinates, without relaxing the allocation cap.
    if (error instanceof RangeError) {
      throw new TypeError(
        "Signature field rect must contain exactly four finite coordinates.",
        { cause: error },
      );
    }
    throw error;
  }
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


/**
 * Validate and snapshot the public options accepted by MajikPAdES.sign().
 *
 * @remarks
 * This constructor validates only the caller-owned request shape and scalar
 * fields. FileLike bytes are detached and bounded by normalizeToBytes();
 * timestamp providers and trust material are snapshotted by their owning
 * service before asynchronous operations.
 */
export function createPAdESSignOptions(
  input: unknown,
): PAdESSignOptions {
  const values = readPlainDataRecord(
    input,
    [
      "profile",
      "field",
      "certificate",
      "keyId",
      "contentsCapacity",
      "allowExperimentalAlgorithms",
      "quantumResistanceRequired",
      "timestamp",
    ],
    "PAdES signing options",
  );

  if (values.profile !== "B-B" && values.profile !== "B-T") {
    throw new TypeError("PAdES signing profile must be B-B or B-T.");
  }
  if (
    values.certificate === undefined ||
    values.certificate === null
  ) {
    throw new TypeError("A FileLike signer certificate is required.");
  }

  const field = createPdfSignatureFieldOptions(
    values.field as PdfSignatureFieldOptions,
  );
  const keyId = values.keyId;
  if (
    keyId !== undefined &&
    (typeof keyId !== "string" ||
      keyId.length === 0 ||
      keyId.length > 128 ||
      /[\u0000-\u001f\u007f]/.test(keyId))
  ) {
    throw new TypeError("keyId must be a bounded Majik Key algorithm identifier.");
  }

  const contentsCapacity = values.contentsCapacity;
  if (
    contentsCapacity !== undefined &&
    (typeof contentsCapacity !== "number" ||
      !Number.isSafeInteger(contentsCapacity) ||
      contentsCapacity < 1 ||
      contentsCapacity > SECURITY_LIMITS.maxPdfContentsBytes)
  ) {
    throw new RangeError(
      "contentsCapacity must be a positive integer within the PDF Contents byte ceiling.",
    );
  }

  const allowExperimentalAlgorithms = values.allowExperimentalAlgorithms;
  if (
    allowExperimentalAlgorithms !== undefined &&
    typeof allowExperimentalAlgorithms !== "boolean"
  ) {
    throw new TypeError("allowExperimentalAlgorithms must be boolean.");
  }

  const quantumResistanceRequired = values.quantumResistanceRequired;
  if (
    quantumResistanceRequired !== undefined &&
    typeof quantumResistanceRequired !== "boolean"
  ) {
    throw new TypeError("quantumResistanceRequired must be boolean.");
  }

  const timestamp = values.timestamp as PAdESBaselineSignOptions["timestamp"];
  if (values.profile === "B-T" && timestamp === undefined) {
    throw new TypeError(
      "PAdES B-T signing requires an explicit RFC 3161 TSA and trust configuration.",
    );
  }
  if (values.profile === "B-B" && timestamp !== undefined) {
    throw new TypeError("Timestamp options are only valid when signing PAdES B-T.");
  }

  return Object.freeze({
    profile: values.profile,
    field,
    certificate: values.certificate as PAdESSignOptions["certificate"],
    ...(keyId === undefined ? {} : { keyId: keyId as PAdESSignOptions["keyId"] }),
    ...(contentsCapacity === undefined ? {} : { contentsCapacity }),
    ...(allowExperimentalAlgorithms === undefined
      ? {}
      : { allowExperimentalAlgorithms }),
    ...(quantumResistanceRequired === undefined
      ? {}
      : { quantumResistanceRequired }),
    ...(timestamp === undefined ? {} : { timestamp }),
  });
}
