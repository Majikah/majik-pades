import { describe, expect, it } from "vitest";
import {
  createPdfByteRange,
  embedPdfContents,
  extractPdfSignedBytes,
  validatePdfByteRange,
} from "../../../src/core/pdf/byte-range.js";

const encoder = new TextEncoder();

function join(parts: readonly Uint8Array[]): Uint8Array {
  const length = parts.reduce((total, part) => total + part.length, 0);
  const output = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    output.set(part, offset);
    offset += part.length;
  }
  return output;
}

describe("PDF signature ByteRange primitives", () => {
  it("creates a two-segment ByteRange excluding the complete Contents token", () => {
    const before = encoder.encode("%PDF-1.7\n1 0 obj\n");
    const token = encoder.encode("<0000000000000000>");
    const after = encoder.encode("\nendobj\n%%EOF\n");
    const document = join([before, token, after]);
    const gap = { start: before.length, end: before.length + token.length };
    const byteRange = createPdfByteRange(document.length, gap);
    validatePdfByteRange(byteRange, document.length, gap);
    expect(byteRange).toEqual([
      0,
      gap.start,
      gap.end,
      document.length - gap.end,
    ]);
    expect(
      extractPdfSignedBytes(document, byteRange, document.length, gap),
    ).toEqual(join([before, after]));
  });

  it("embeds CMS bytes into the fixed hexadecimal placeholder without shifting offsets", () => {
    const before = encoder.encode("%PDF\n<");
    const placeholder = encoder.encode("000000000000");
    const after = encoder.encode(">\n%%EOF");
    const document = join([before, placeholder, after]);
    const gap = {
      start: before.length - 1,
      end: before.length + placeholder.length + 1,
    };
    const embedded = embedPdfContents(document, gap, Uint8Array.of(0xab, 0xcd));
    expect(embedded.length).toBe(document.length);
    expect(
      new TextDecoder().decode(embedded.subarray(gap.start, gap.end)),
    ).toBe("<ABCD00000000>");
    expect(embedded.subarray(0, gap.start)).toEqual(
      document.subarray(0, gap.start),
    );
    expect(embedded.subarray(gap.end)).toEqual(document.subarray(gap.end));
  });

  it("rejects out-of-bounds, overlapping, incomplete, and incorrectly gapped ranges", () => {
    expect(() => validatePdfByteRange([0, 10, 9, 11], 20)).toThrow(
      /overlapping/,
    );
    expect(() => validatePdfByteRange([0, 10, 12, 7], 20)).toThrow(
      /revision boundary/,
    );
    expect(() => validatePdfByteRange([0, 10, 20, 0], 20)).toThrow(/empty/);
    expect(() => validatePdfByteRange([1, 10, 12, 8], 20)).toThrow(/byte zero/);
    expect(() =>
      validatePdfByteRange([0, 10, 15, 5], 20, { start: 10, end: 14 }),
    ).toThrow(/exclude exactly/);
    expect(() => createPdfByteRange(20, { start: 0, end: 4 })).toThrow(
      /interior span/,
    );
  });

  it("does not mutate source buffers when extracting or embedding", () => {
    const document = encoder.encode("A<0000>B");
    const sourceCopy = new Uint8Array(document);
    const gap = { start: 1, end: 7 };
    const range = createPdfByteRange(document.length, gap);
    extractPdfSignedBytes(document, range, document.length, gap);
    const embedded = embedPdfContents(document, gap, Uint8Array.of(0x12));
    expect(document).toEqual(sourceCopy);
    expect(embedded).not.toBe(document);
  });
});
