import { describe, expect, it } from "vitest";
import { getPreparedPdfSignatureInput } from "../../../src/adapters/libpdf-core/pdf-backend.js";
import type { PreparedPdfSignature } from "../../../src/core/pdf/types.js";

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

describe("LibPdfBackend prepared signing input", () => {
  it("extracts exactly the bytes covered by the prepared ByteRange", () => {
    const before = encoder.encode("%PDF-1.7\n");
    const token = encoder.encode("<A5A5A5A5>");
    const after = encoder.encode("\n%%EOF\n");
    const document = join([before, token, after]);
    const prepared: PreparedPdfSignature = Object.freeze({
      document,
      byteRange: Object.freeze([
        0,
        before.length,
        before.length + token.length,
        after.length,
      ] as const),
      contentsOffset: before.length,
      contentsCapacity: 4,
      fieldName: "Signature1",
      revision: 1,
    });

    expect(getPreparedPdfSignatureInput(prepared)).toEqual(
      join([before, after]),
    );
  });

  it("rejects a prepared signature whose gap does not match its ByteRange", () => {
    const document = encoder.encode("%PDF-1.7\n<0000>\n%%EOF\n");
    const prepared: PreparedPdfSignature = Object.freeze({
      document,
      byteRange: Object.freeze([0, 8, 14, document.length - 14] as const),
      contentsOffset: 9,
      contentsCapacity: 2,
      fieldName: "Signature1",
      revision: 1,
    });

    expect(() => getPreparedPdfSignatureInput(prepared)).toThrow();
  });
});
