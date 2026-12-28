import { describe, expect, it } from "vitest";
import type { Asn1Limits, Asn1Value } from "../../../src/core/asn1/types.js";
import { StrictAsn1Codec } from "../../../src/core/asn1/strict-codec.js";

const codec = new StrictAsn1Codec();
const limits: Asn1Limits = {
  maxBytes: 1024,
  maxDepth: 8,
  maxNodes: 32,
  maxValueLength: 512,
};

function integer(value: number): Asn1Value {
  return {
    tagClass: 0,
    tagNumber: 2,
    constructed: false,
    value: Uint8Array.of(value),
  };
}

describe("StrictAsn1Codec", () => {
  it("encodes canonical DER and sorts SET members by their complete encodings", () => {
    const set: Asn1Value = {
      tagClass: 0,
      tagNumber: 17,
      constructed: true,
      value: [integer(2), integer(1)],
    };
    const encoded = codec.encodeDer(set);
    expect(Array.from(encoded)).toEqual([
      0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02,
    ]);
    expect(codec.decodeDer(encoded, limits)).toEqual({
      tagClass: 0,
      tagNumber: 17,
      constructed: true,
      value: [integer(1), integer(2)],
    });
  });

  it("encodes high tag numbers without 32-bit truncation", () => {
    const value: Asn1Value = {
      tagClass: 2,
      tagNumber: 0x1_0000_0000,
      constructed: false,
      value: Uint8Array.of(0x01),
    };
    const encoded = codec.encodeDer(value);
    expect(Array.from(encoded)).toEqual([
      0x9f, 0x90, 0x80, 0x80, 0x80, 0x00, 0x01, 0x01,
    ]);
    expect(codec.decodeDer(encoded, limits)).toEqual(value);
  });

  it("decodes constructed indefinite-length BER within the declared limits", () => {
    const ber = Uint8Array.of(0x30, 0x80, 0x02, 0x01, 0x01, 0x00, 0x00);
    const decoded = codec.decodeBer(ber, limits);
    expect(decoded.constructed).toBe(true);
    expect(decoded.value).toHaveLength(1);
  });

  it("rejects indefinite length in DER and primitive indefinite BER", () => {
    expect(() =>
      codec.decodeDer(Uint8Array.of(0x30, 0x80, 0x00, 0x00), limits),
    ).toThrow(/Indefinite length/);
    expect(() =>
      codec.decodeBer(Uint8Array.of(0x04, 0x80, 0x00, 0x00), limits),
    ).toThrow(/Indefinite length/);
  });

  it("rejects non-minimal DER integers and lengths", () => {
    expect(() =>
      codec.decodeDer(Uint8Array.of(0x02, 0x02, 0x00, 0x01), limits),
    ).toThrow(/redundant sign octet/);
    expect(() =>
      codec.decodeDer(Uint8Array.of(0x04, 0x81, 0x01, 0xaa), limits),
    ).toThrow(/not minimally encoded/);
  });

  it("rejects malformed tags, object identifiers, truncation, and trailing bytes", () => {
    expect(() =>
      codec.decodeDer(Uint8Array.of(0x1f, 0x80, 0x1f, 0x00), limits),
    ).toThrow(/high-tag-number/);
    expect(() =>
      codec.decodeDer(Uint8Array.of(0x06, 0x02, 0x80, 0x2a), limits),
    ).toThrow(/OBJECT IDENTIFIER/);
    expect(() =>
      codec.decodeDer(Uint8Array.of(0x04, 0x03, 0x01), limits),
    ).toThrow(/exceeds its parent boundary/);
    expect(() =>
      codec.decodeDer(Uint8Array.of(0x05, 0x00, 0x05, 0x00), limits),
    ).toThrow(/trailing bytes/);
  });

  it("enforces byte, depth, node, and value-length limits", () => {
    expect(() =>
      codec.decodeDer(Uint8Array.of(0x04, 0x02, 0xaa, 0xbb), {
        ...limits,
        maxBytes: 3,
      }),
    ).toThrow(/maxBytes/);
    expect(() =>
      codec.decodeDer(Uint8Array.of(0x30, 0x03, 0x02, 0x01, 0x01), {
        ...limits,
        maxDepth: 0,
      }),
    ).toThrow(/positive safe integer/);
    expect(() =>
      codec.decodeDer(Uint8Array.of(0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x01), {
        ...limits,
        maxDepth: 1,
      }),
    ).toThrow(/maxDepth/);
    expect(() =>
      codec.decodeDer(Uint8Array.of(0x30, 0x03, 0x02, 0x01, 0x01), {
        ...limits,
        maxNodes: 1,
      }),
    ).toThrow(/maxNodes/);
    expect(() =>
      codec.decodeDer(Uint8Array.of(0x04, 0x02, 0xaa, 0xbb), {
        ...limits,
        maxValueLength: 1,
      }),
    ).toThrow(/maxValueLength/);
  });
});
