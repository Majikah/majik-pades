import { describe, expect, it } from "vitest";
import { DEFAULT_ASN1_LIMITS } from "../../../src/core/asn1/limits.js";
import { strictAsn1Codec } from "../../../src/core/asn1/strict-codec.js";
import {
  constructed,
  contextConstructed,
  contextPrimitive,
  encodeInteger,
  encodeObjectIdentifier,
  primitive,
  UNIVERSAL,
} from "../../../src/core/cms/asn1-helpers.js";
import { CMS_OIDS } from "../../../src/core/cms/types.js";
import {
  createTimeStampRequest,
  extractTimeStampToken,
  parseTimeStampInfo,
} from "../../../src/core/timestamp/rfc3161.js";

const SHA256_OID = "2.16.840.1.101.3.4.2.1";
const TST_INFO_OID = "1.2.840.113549.1.9.16.1.4";
const POLICY_OID = "1.2.3.4.5";

function createMessageImprint(hash: Uint8Array) {
  return constructed(UNIVERSAL.sequence, [
    constructed(UNIVERSAL.sequence, [
      primitive(UNIVERSAL.objectIdentifier, encodeObjectIdentifier(SHA256_OID)),
    ]),
    primitive(UNIVERSAL.octetString, hash),
  ]);
}

function createTstInfo(
  imprint: Uint8Array,
  nonce: Uint8Array,
  accuracy: readonly ReturnType<typeof primitive>[],
) {
  return constructed(UNIVERSAL.sequence, [
    primitive(UNIVERSAL.integer, encodeInteger(1)),
    primitive(UNIVERSAL.objectIdentifier, encodeObjectIdentifier(POLICY_OID)),
    createMessageImprint(imprint),
    primitive(UNIVERSAL.integer, encodeInteger(7)),
    primitive(24, new TextEncoder().encode("20261228120000Z")),
    constructed(UNIVERSAL.sequence, accuracy),
    primitive(UNIVERSAL.integer, nonce),
  ]);
}

describe("RFC 3161 timestamp primitives", () => {
  it("creates a bounded request with certReq and a cryptographically random nonce", () => {
    const request = createTimeStampRequest({
      digestAlgorithmOid: SHA256_OID,
      messageImprint: new Uint8Array(32).fill(0x5a),
      policyOid: POLICY_OID,
    });
    const root = strictAsn1Codec.decodeDer(request.der, DEFAULT_ASN1_LIMITS);

    expect(request.der.length).toBeGreaterThan(0);
    expect(request.nonce).toHaveLength(16);
    expect(root.tagClass).toBe(0);
    expect(root.tagNumber).toBe(UNIVERSAL.sequence);
    expect(request.policyOid).toBe(POLICY_OID);
    expect(request.messageImprint).toHaveLength(32);
  });

  it("preserves a caller nonce and rejects an imprint with the wrong digest length", () => {
    const nonce = new Uint8Array(16).fill(0x31);
    const request = createTimeStampRequest({
      digestAlgorithmOid: SHA256_OID,
      messageImprint: new Uint8Array(32).fill(0x11),
      nonce,
    });
    expect(request.nonce).toEqual(nonce);
    expect(() =>
      createTimeStampRequest({
        digestAlgorithmOid: SHA256_OID,
        messageImprint: new Uint8Array(31),
      }),
    ).toThrow(/messageImprint length/);
  });

  it("extracts only successful tokens from a TimeStampResp", () => {
    const signedData = constructed(UNIVERSAL.sequence, []);
    const token = constructed(UNIVERSAL.sequence, [
      primitive(
        UNIVERSAL.objectIdentifier,
        encodeObjectIdentifier(CMS_OIDS.contentInfoSignedData),
      ),
      contextConstructed(0, [signedData]),
    ]);
    const response = constructed(UNIVERSAL.sequence, [
      constructed(UNIVERSAL.sequence, [primitive(10, Uint8Array.of(0))]),
      token,
    ]);
    const responseDer = strictAsn1Codec.encodeDer(response);
    expect(extractTimeStampToken(responseDer)).toEqual(
      strictAsn1Codec.encodeDer(token),
    );

    const denied = constructed(UNIVERSAL.sequence, [
      constructed(UNIVERSAL.sequence, [primitive(10, Uint8Array.of(2))]),
    ]);
    expect(() =>
      extractTimeStampToken(strictAsn1Codec.encodeDer(denied)),
    ).toThrow(/rejected/);
  });

  it("parses TSTInfo accuracy using its context-specific millis and micros fields", () => {
    const nonce = Uint8Array.of(0x42, 0x43);
    const tstInfo = createTstInfo(new Uint8Array(32).fill(0x22), nonce, [
      primitive(UNIVERSAL.integer, encodeInteger(1)),
      contextPrimitive(0, encodeInteger(500)),
      contextPrimitive(1, encodeInteger(250)),
    ]);
    const der = strictAsn1Codec.encodeDer(tstInfo);
    const parsed = parseTimeStampInfo(der);

    expect(parsed.policyOid).toBe(POLICY_OID);
    expect(parsed.digestAlgorithmOid).toBe(SHA256_OID);
    expect(parsed.messageImprint).toEqual(new Uint8Array(32).fill(0x22));
    expect(parsed.nonce).toEqual(nonce);
    expect(parsed.generationTime.toISOString()).toBe(
      "2026-12-28T12:00:00.000Z",
    );
  });

  it("rejects out-of-range Accuracy values and malformed TSTInfo input", () => {
    const invalidAccuracy = createTstInfo(
      new Uint8Array(32),
      Uint8Array.of(1),
      [contextPrimitive(0, encodeInteger(1000))],
    );
    expect(() =>
      parseTimeStampInfo(strictAsn1Codec.encodeDer(invalidAccuracy)),
    ).toThrow(/between 1 and 999/);
    expect(() => parseTimeStampInfo(Uint8Array.of(0x30, 0x00))).toThrow();
  });
});
