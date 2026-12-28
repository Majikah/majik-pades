/** Return a detached copy of byte input. */
export function copyBytes(value: Uint8Array): Uint8Array {
  if (!(value instanceof Uint8Array))
    throw new TypeError("Expected Uint8Array input.");
  return Uint8Array.from(value);
}
/** Concatenate byte arrays without mutating any input. */
export function concatBytes(
  parts: readonly Uint8Array[],
  maxBytes = 0x7fffffff,
): Uint8Array {
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0)
    throw new RangeError("maxBytes must be a non-negative safe integer.");
  let total = 0;
  for (const part of parts) {
    if (!(part instanceof Uint8Array))
      throw new TypeError("Every byte part must be a Uint8Array.");
    total += part.byteLength;
    if (!Number.isSafeInteger(total) || total > maxBytes)
      throw new RangeError("Combined byte input exceeds maxBytes.");
  }
  const output = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    output.set(part, offset);
    offset += part.byteLength;
  }
  return output;
}
/** Compare byte arrays without early exit after the first differing byte. */
export function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (!(left instanceof Uint8Array) || !(right instanceof Uint8Array))
    return false;
  if (left.byteLength !== right.byteLength) return false;
  let difference = 0;
  for (let i = 0; i < left.byteLength; i++) difference |= left[i]! ^ right[i]!;
  return difference === 0;
}
