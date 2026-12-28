import { concatBytes } from "./bytes.js";
/** Collect an async byte stream with a mandatory caller-supplied byte limit. */
export async function collectBytes(
  source: AsyncIterable<Uint8Array>,
  maxBytes: number,
): Promise<Uint8Array> {
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0)
    throw new RangeError("maxBytes must be a non-negative safe integer.");
  const chunks: Uint8Array[] = [];
  let total = 0;
  for await (const chunk of source) {
    if (!(chunk instanceof Uint8Array))
      throw new TypeError("Byte stream yielded a non-Uint8Array chunk.");
    total += chunk.byteLength;
    if (!Number.isSafeInteger(total) || total > maxBytes)
      throw new RangeError("Byte stream exceeded maxBytes.");
    chunks.push(Uint8Array.from(chunk));
  }
  return concatBytes(chunks, maxBytes);
}
