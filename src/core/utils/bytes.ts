import { SECURITY_LIMITS } from "../security/limits.js";

/** Return a detached copy of byte input under the shared hard byte ceiling. */
export function copyBytes(value: Uint8Array): Uint8Array {
  if (!(value instanceof Uint8Array)) {
    throw new TypeError("Expected Uint8Array input.");
  }
  if (value.byteLength > SECURITY_LIMITS.maxUtilityBytes) {
    throw new RangeError("Byte input exceeds the configured utility limit.");
  }
  return Uint8Array.from(value);
}

/** Concatenate byte arrays without mutating inputs or exceeding the hard limit. */
export function concatBytes(
  parts: readonly Uint8Array[],
  maxBytes = SECURITY_LIMITS.maxUtilityBytes,
): Uint8Array {
  if (!Array.isArray(parts) || parts.length > SECURITY_LIMITS.maxStreamChunks) {
    throw new RangeError("Byte parts must be an array within the configured item limit.");
  }
  if (
    !Number.isSafeInteger(maxBytes) ||
    maxBytes < 0 ||
    maxBytes > SECURITY_LIMITS.maxUtilityBytes
  ) {
    throw new RangeError("maxBytes must be within the shared utility byte ceiling.");
  }
  const byteParts: readonly Uint8Array[] = parts;
  let total = 0;
  for (const part of byteParts) {
    if (!(part instanceof Uint8Array)) {
      throw new TypeError("Every byte part must be a Uint8Array.");
    }
    total += part.byteLength;
    if (!Number.isSafeInteger(total) || total > maxBytes) {
      throw new RangeError("Combined byte input exceeds maxBytes.");
    }
  }
  const output = new Uint8Array(total);
  let offset = 0;
  for (const part of byteParts) {
    output.set(part, offset);
    offset += part.byteLength;
  }
  return output;
}

/** Compare byte arrays without early exit after the first differing byte. */
export function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (!(left instanceof Uint8Array) || !(right instanceof Uint8Array)) {
    return false;
  }
  if (left.byteLength !== right.byteLength) return false;
  let difference = 0;
  for (let index = 0; index < left.byteLength; index += 1) {
    difference |= left[index]! ^ right[index]!;
  }
  return difference === 0;
}
