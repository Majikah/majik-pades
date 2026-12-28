import { describe, expect, it } from "vitest";
import {
  base64ToBytes,
  bytesToBase64,
} from "../../../src/core/utils/base64.js";
import {
  concatBytes,
  copyBytes,
  equalBytes,
} from "../../../src/core/utils/bytes.js";
import { collectBytes } from "../../../src/core/utils/stream.js";
import {
  createPdfSignatureFieldOptions,
  createSigningKeyReference,
} from "../../../src/core/utils/constructors.js";
import type { PdfSignatureFieldOptions } from "../../../src/core/pdf/types.js";
describe("pure utilities", () => {
  it("copies, concatenates and compares bytes without mutating inputs", () => {
    const a = new Uint8Array([1, 2]);
    const b = new Uint8Array([3]);
    expect(concatBytes([a, b])).toEqual(new Uint8Array([1, 2, 3]));
    const copy = copyBytes(a);
    expect(copy).not.toBe(a);
    copy[0] = 9;
    expect(a[0]).toBe(1);
    expect(equalBytes(a, new Uint8Array([1, 2]))).toBe(true);
    expect(equalBytes(a, b)).toBe(false);
    expect(() => concatBytes([a, b], 2)).toThrow(/maxBytes/);
  });
  it("uses canonical RFC 4648 Base64 and enforces size bounds", () => {
    const value = new Uint8Array([0, 1, 2, 253, 254, 255]);
    expect(bytesToBase64(value)).toBe("AAEC/f7/");
    expect(base64ToBytes("AAEC/f7/")).toEqual(value);
    expect(base64ToBytes("")).toEqual(new Uint8Array());
    expect(() => base64ToBytes("AAEC ")).toThrow();
    expect(() => base64ToBytes("AAEC", 1)).toThrow(/maxBytes/);
  });
  it("collects async chunks under an explicit maximum", async () => {
    async function* chunks() {
      yield new Uint8Array([1, 2]);
      yield new Uint8Array([3]);
    }
    expect(await collectBytes(chunks(), 3)).toEqual(new Uint8Array([1, 2, 3]));
    await expect(collectBytes(chunks(), 2)).rejects.toThrow(/maxBytes/);
  });
  it("creates validated immutable request values", () => {
    const ref = createSigningKeyReference("account", "pq:ml-dsa-87");
    expect(Object.isFrozen(ref)).toBe(true);
    const field = createPdfSignatureFieldOptions({
      name: "Signature1",
      page: 0,
      rect: [0, 0, 200, 80],
    });
    expect(Object.isFrozen(field)).toBe(true);
    expect(Object.isFrozen(field.rect)).toBe(true);
    expect(() =>
      createPdfSignatureFieldOptions({ name: "", page: 0, rect: [0, 0, 1, 1] }),
    ).toThrow();
    expect(() =>
      createPdfSignatureFieldOptions({
        name: "Signature1",
        page: -1,
        rect: [0, 0, 1, 1],
      }),
    ).toThrow();
  });
  it("rejects malformed runtime rectangles without trusting Array.isArray types", () => {
    const invalidCoordinate: unknown = {
      name: "Signature1",
      page: 0,
      rect: [0, "1", 200, 80],
    };
    const invalidLength: unknown = {
      name: "Signature1",
      page: 0,
      rect: [0, 1, 2, 3, 4],
    };
    expect(() =>
      createPdfSignatureFieldOptions(
        invalidCoordinate as PdfSignatureFieldOptions,
      ),
    ).toThrow(/four finite coordinates/);
    expect(() =>
      createPdfSignatureFieldOptions(invalidLength as PdfSignatureFieldOptions),
    ).toThrow(/four finite coordinates/);
  });
});
