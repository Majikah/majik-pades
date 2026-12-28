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
import {
  createPAdESSignOptions,
  inspectPAdESDocumentSnapshot,
  normalizeToBytes,
  planPAdESUpgrade,
} from "../../../src/core/utils/index.js";
import type { PdfDocumentSnapshot, PdfSignatureFieldOptions } from "../../../src/core/pdf/types.js";

describe("pure and input-normalization utilities", () => {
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

  it("normalizes Majik Signature FileLike inputs into detached, bounded bytes", async () => {
    const input = new Uint8Array([4, 5, 6]);
    const normalized = await normalizeToBytes(input);
    expect(normalized).toEqual(input);
    expect(normalized).not.toBe(input);

    const arrayBuffer = new Uint8Array([7, 8]).buffer;
    expect(await normalizeToBytes(arrayBuffer)).toEqual(new Uint8Array([7, 8]));

    const blob = new Blob([new Uint8Array([9, 10]).buffer]);
    expect(await normalizeToBytes(blob)).toEqual(new Uint8Array([9, 10]));
    await expect(normalizeToBytes(input, 2)).rejects.toThrow(/maxBytes/);
    await expect(normalizeToBytes(blob, 1)).rejects.toThrow(/maxBytes/);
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

  it("validates and snapshots account-first public signing options", () => {
    const options = createPAdESSignOptions({
      profile: "B-B",
      certificate: new Uint8Array([0x30, 0x00]),
      keyId: "ed25519",
      field: {
        name: "Signature-Options",
        page: 0,
        rect: [0, 0, 120, 40],
      },
    });
    expect(Object.isFrozen(options)).toBe(true);
    expect(Object.isFrozen(options.field)).toBe(true);
    expect(options.profile).toBe("B-B");
    expect(options.keyId).toBe("ed25519");
    expect(() => createPAdESSignOptions({
      profile: "B-LTA",
      certificate: new Uint8Array([0x30]),
      field: { name: "S1", page: 0, rect: [0, 0, 10, 10] },
    })).toThrow(/B-B or B-T/);
    expect(() => createPAdESSignOptions({
      profile: "B-B",
      certificate: new Uint8Array([0x30]),
      contentsCapacity: 0,
      field: { name: "S1", page: 0, rect: [0, 0, 10, 10] },
    })).toThrow(/contentsCapacity/);
    expect(() => createPAdESSignOptions({
      profile: "B-B",
      certificate: new Uint8Array([0x30]),
      field: { name: "S1", page: 0, rect: [0, 0, 10, 10] },
      get keyId(): string { throw new Error("getter must not run"); },
    })).toThrow(/accessor/);
  });

  it("summarizes an already-parsed snapshot without side effects", () => {
    const snapshot: PdfDocumentSnapshot = {
      pdfVersion: "1.7",
      byteLength: 100,
      revisionCount: 1,
      encrypted: false,
      signatures: [],
      fields: [{
        name: "Signature1",
        page: 0,
        rect: [0, 0, 100, 40],
      }],
    };
    expect(inspectPAdESDocumentSnapshot(snapshot)).toEqual({
      pdfVersion: "1.7",
      byteLength: 100,
      revisionCount: 1,
      encrypted: false,
      signatureCount: 0,
      documentTimestampCount: 0,
      signatureFieldNames: [],
      emptySignatureFieldNames: ["Signature1"],
    });
  });

  it("plans profile upgrades but never performs PDF or TSA operations", () => {
    expect(planPAdESUpgrade("B-B", "B-LTA").steps).toEqual([
      "request-signature-timestamp",
      "acquire-validation-material",
      "append-validation-data",
      "append-archival-timestamp",
    ]);
    expect(planPAdESUpgrade("B-LT", "B-LTA").steps).toEqual([
      "append-archival-timestamp",
    ]);
    expect(() => planPAdESUpgrade("B-LTA", "B-B")).toThrow(/downgrade/);
  });
});
