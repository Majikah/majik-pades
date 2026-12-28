import type { FileLike } from "@majikah/majik-signature";
import { SECURITY_LIMITS } from "../security/limits.js";

export type { FileLike } from "@majikah/majik-signature";

/**
 * Normalize a Majik Signature-compatible file input into detached bytes.
 *
 * The declared Blob size and the materialized byte length are both checked
 * against the caller limit. The caller limit may narrow, but never raise, the
 * package utility ceiling.
 */
export async function normalizeToBytes(
  input: FileLike,
  maxBytes: number = SECURITY_LIMITS.maxUtilityBytes,
): Promise<Uint8Array> {
  if (
    !Number.isSafeInteger(maxBytes) ||
    maxBytes < 0 ||
    maxBytes > SECURITY_LIMITS.maxUtilityBytes
  ) {
    throw new RangeError("maxBytes must be within the shared utility byte ceiling.");
  }

  if (input instanceof Uint8Array) {
    if (input.byteLength > maxBytes) {
      throw new RangeError("File input exceeds maxBytes.");
    }
    return new Uint8Array(input);
  }

  if (input instanceof ArrayBuffer) {
    if (input.byteLength > maxBytes) {
      throw new RangeError("File input exceeds maxBytes.");
    }
    return new Uint8Array(input.slice(0));
  }

  if (typeof Blob !== "undefined" && input instanceof Blob) {
    let declaredSize: number;
    let buffer: ArrayBuffer;
    try {
      declaredSize = input.size;
      if (!Number.isSafeInteger(declaredSize) || declaredSize < 0 || declaredSize > maxBytes) {
        throw new RangeError("Blob input exceeds maxBytes.");
      }
      buffer = await input.arrayBuffer();
    } catch (error: unknown) {
      if (error instanceof RangeError) throw error;
      throw new TypeError("Blob input could not be materialized safely.", { cause: error });
    }
    if (buffer.byteLength > maxBytes || buffer.byteLength !== declaredSize) {
      throw new RangeError("Blob materialized outside its declared byte limit.");
    }
    return new Uint8Array(buffer);
  }

  throw new TypeError(
    "Unsupported file input. Expected Blob, File, Uint8Array, or ArrayBuffer.",
  );
}
