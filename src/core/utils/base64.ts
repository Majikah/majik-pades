import { SECURITY_LIMITS } from "../security/limits.js";

const BASE64 =
  /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

/** Encode bytes as canonical RFC 4648 Base64 within a bounded input size. */
export function bytesToBase64(
  bytes: Uint8Array,
  maxBytes = SECURITY_LIMITS.maxUtilityBytes,
): string {
  assertByteLimit(maxBytes);
  if (!(bytes instanceof Uint8Array)) {
    throw new TypeError("Expected Uint8Array input.");
  }
  if (bytes.byteLength > maxBytes) {
    throw new RangeError("Base64 source exceeds maxBytes.");
  }
  let binary = "";
  const chunkSize = 0x6000;
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    binary += String.fromCharCode(
      ...bytes.subarray(offset, Math.min(offset + chunkSize, bytes.length)),
    );
  }
  return btoa(binary);
}

/**
 * Decode canonical RFC 4648 Base64.
 * The encoded length is bounded before atob allocates the decoded string.
 */
export function base64ToBytes(
  value: string,
  maxBytes = SECURITY_LIMITS.maxUtilityBytes,
): Uint8Array {
  assertByteLimit(maxBytes);
  if (typeof value !== "string") {
    throw new TypeError("Base64 input must be a string.");
  }
  const maxEncodedLength = Math.ceil(maxBytes / 3) * 4;
  if (value.length > maxEncodedLength) {
    throw new RangeError("Base64 input exceeds maxBytes.");
  }
  if (value.length % 4 !== 0 || !BASE64.test(value)) {
    throw new TypeError(
      "Base64 input must use canonical RFC 4648 alphabet and padding.",
    );
  }
  const padding = value.endsWith("==") ? 2 : value.endsWith("=") ? 1 : 0;
  const expectedLength = (value.length / 4) * 3 - padding;
  if (!Number.isSafeInteger(expectedLength) || expectedLength > maxBytes) {
    throw new RangeError("Decoded Base64 input exceeds maxBytes.");
  }
  const binary = atob(value);
  if (binary.length !== expectedLength) {
    throw new TypeError("Base64 decoder returned an unexpected decoded length.");
  }
  const output = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    output[index] = binary.charCodeAt(index);
  }
  if (bytesToBase64(output, maxBytes) !== value) {
    throw new TypeError("Base64 input is not canonical.");
  }
  return output;
}

function assertByteLimit(maxBytes: number): void {
  if (
    !Number.isSafeInteger(maxBytes) ||
    maxBytes < 0 ||
    maxBytes > SECURITY_LIMITS.maxUtilityBytes
  ) {
    throw new RangeError("maxBytes must be within the shared utility byte ceiling.");
  }
}
