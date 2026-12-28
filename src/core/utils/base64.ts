const BASE64 =
  /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
/** Encode bytes as canonical RFC 4648 Base64 without Node-specific Buffer APIs. */
export function bytesToBase64(bytes: Uint8Array): string {
  if (!(bytes instanceof Uint8Array))
    throw new TypeError("Expected Uint8Array input.");
  let binary = "";
  const chunkSize = 0x6000;
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    binary += String.fromCharCode(
      ...bytes.subarray(offset, Math.min(offset + chunkSize, bytes.length)),
    );
  }
  return btoa(binary);
}
/** Decode canonical RFC 4648 Base64; rejects whitespace and non-canonical encodings. */
export function base64ToBytes(
  value: string,
  maxBytes = 0x7fffffff,
): Uint8Array {
  if (typeof value !== "string" || !BASE64.test(value))
    throw new TypeError(
      "Base64 input must use canonical RFC 4648 alphabet and padding.",
    );
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0)
    throw new RangeError("maxBytes must be a non-negative safe integer.");
  if (value.length > Math.ceil(maxBytes / 3) * 4 + 4)
    throw new RangeError("Base64 input exceeds maxBytes.");
  const binary = atob(value);
  if (binary.length > maxBytes)
    throw new RangeError("Decoded Base64 input exceeds maxBytes.");
  const output = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) output[i] = binary.charCodeAt(i);
  if (bytesToBase64(output) !== value)
    throw new TypeError("Base64 input is not canonical.");
  return output;
}
