import { concatBytes } from "./bytes.js";
import { SECURITY_LIMITS } from "../security/limits.js";

/**
 * Collect an async byte stream under caller and package byte limits.
 * Chunk counts are bounded separately so an endless stream of empty chunks
 * cannot consume unbounded CPU or array memory.
 */
export async function collectBytes(
  source: AsyncIterable<Uint8Array>,
  maxBytes: number,
  maxChunks: number = SECURITY_LIMITS.maxStreamChunks,
): Promise<Uint8Array> {
  if (
    !Number.isSafeInteger(maxBytes) ||
    maxBytes < 0 ||
    maxBytes > SECURITY_LIMITS.maxUtilityBytes
  ) {
    throw new RangeError("maxBytes must be within the shared utility byte ceiling.");
  }
  if (
    !Number.isSafeInteger(maxChunks) ||
    maxChunks < 1 ||
    maxChunks > SECURITY_LIMITS.maxStreamChunks
  ) {
    throw new RangeError("maxChunks must be within the shared stream chunk ceiling.");
  }
  if (
    source === null ||
    source === undefined ||
    typeof source[Symbol.asyncIterator] !== "function"
  ) {
    throw new TypeError("Byte source must be an AsyncIterable.");
  }

  const chunks: Uint8Array[] = [];
  let total = 0;
  for await (const chunk of source) {
    if (!(chunk instanceof Uint8Array)) {
      throw new TypeError("Byte stream yielded a non-Uint8Array chunk.");
    }
    if (chunks.length >= maxChunks) {
      throw new RangeError("Byte stream exceeded maxChunks.");
    }
    total += chunk.byteLength;
    if (!Number.isSafeInteger(total) || total > maxBytes) {
      throw new RangeError("Byte stream exceeded maxBytes.");
    }
    chunks.push(Uint8Array.from(chunk));
  }
  return concatBytes(chunks, maxBytes);
}
