import { describe, expect, it } from "vitest";
import { strictAsn1Codec } from "../../../src/core/asn1/strict-codec.js";
import {
  constructed,
  encodeObjectIdentifier,
  primitive,
  UNIVERSAL,
} from "../../../src/core/cms/asn1-helpers.js";
import {
  countCmsSignerInfos,
  decodeCmsSignedData,
  encodeCmsSignedData,
} from "../../../src/core/cms/codec.js";
import {
  createPadesSignedAttributes,
  encodeSignedAttributesForSignature,
} from "../../../src/core/cms/attributes.js";
import { validatePadesCmsStructure } from "../../../src/core/cms/validate.js";
import {
  CMS_OIDS,
  type CmsSignedData,
  type CmsSignerInfo,
} from "../../../src/core/cms/types.js";

const sha256 = Object.freeze({ oid: CMS_OIDS.digestSha256 });
const signatureAlgorithm = Object.freeze({ oid: "1.3.101.112" });

function createSigner(): CmsSignerInfo {
  return Object.freeze({
    version: 1,
    signerIdentifier: Object.freeze({
      kind: "issuer-and-serial-number" as const,
      issuer: constructed(UNIVERSAL.sequence, []),
      serialNumber: Uint8Array.of(1, 2, 3),
    }),
    digestAlgorithm: sha256,
    signedAttributes: createPadesSignedAttributes(
      new Uint8Array(32).fill(0x11),
      new Uint8Array(32).fill(0x22),
    ),
    signatureAlgorithm,
    signature: new Uint8Array(64).fill(0x33),
  });
}

function createSignedData(
  signerInfos: readonly CmsSignerInfo[] = [createSigner()],
): CmsSignedData {
  return Object.freeze({
    version: 1,
    digestAlgorithms: Object.freeze([sha256]),
    encapContentInfo: Object.freeze({ contentType: CMS_OIDS.contentTypeData }),
    signerInfos: Object.freeze([...signerInfos]),
  });
}

describe("CMS SignedData codec and PAdES structure policy", () => {
  it("round-trips detached SignedData and validates one SignerInfo with mandatory attributes", () => {
    const source = createSignedData();
    const der = encodeCmsSignedData(source, strictAsn1Codec);
    const decoded = decodeCmsSignedData(der, strictAsn1Codec);
    expect(decoded.signerInfos).toHaveLength(1);
    expect(decoded.encapContentInfo.content).toBeUndefined();
    expect(validatePadesCmsStructure(decoded).valid).toBe(true);
  });

  it("encodes the PAdES-recommended RFC 10073 composite in one SignerInfo with SHA-512", () => {
    const compositeOid = "1.3.6.1.5.5.7.6.45";
    const sha512 = Object.freeze({ oid: "2.16.840.1.101.3.4.2.3" });
    const signer: CmsSignerInfo = Object.freeze({
      ...createSigner(),
      digestAlgorithm: sha512,
      signedAttributes: createPadesSignedAttributes(
        new Uint8Array(64).fill(0x51),
        new Uint8Array(32).fill(0x22),
      ),
      signatureAlgorithm: Object.freeze({ oid: compositeOid }),
      signature: new Uint8Array(3309 + 72).fill(0x45),
    });
    const source: CmsSignedData = Object.freeze({
      ...createSignedData([signer]),
      digestAlgorithms: Object.freeze([sha512]),
    });

    const der = encodeCmsSignedData(source, strictAsn1Codec);
    const decoded = decodeCmsSignedData(der, strictAsn1Codec);
    const result = validatePadesCmsStructure(decoded);

    expect(decoded.signerInfos).toHaveLength(1);
    expect(decoded.digestAlgorithms).toEqual([sha512]);
    expect(decoded.signerInfos[0]!.digestAlgorithm).toEqual(sha512);
    expect(decoded.signerInfos[0]!.signatureAlgorithm).toEqual({ oid: compositeOid });
    expect(decoded.signerInfos[0]!.signature).toHaveLength(3381);
    expect(decoded.signerInfos[0]!.signatureAlgorithm.parameters).toBeUndefined();
    expect(result.valid).toBe(true);
    expect(countCmsSignerInfos(der, strictAsn1Codec)).toBe(1);
  });

  it("round-trips the RFC 10073 ML-DSA-44 Ed25519 CMS composite structure", () => {
    const compositeOid = "1.3.6.1.5.5.7.6.39";
    const sha512 = Object.freeze({ oid: "2.16.840.1.101.3.4.2.3" });
    const signer: CmsSignerInfo = Object.freeze({
      ...createSigner(),
      digestAlgorithm: sha512,
      signedAttributes: createPadesSignedAttributes(
        new Uint8Array(64).fill(0x39),
        new Uint8Array(32).fill(0x22),
      ),
      signatureAlgorithm: Object.freeze({ oid: compositeOid }),
      signature: new Uint8Array(2484).fill(0x39),
    });
    const source: CmsSignedData = Object.freeze({
      ...createSignedData([signer]),
      digestAlgorithms: Object.freeze([sha512]),
    });

    const der = encodeCmsSignedData(source, strictAsn1Codec);
    const decoded = decodeCmsSignedData(der, strictAsn1Codec);
    expect(decoded.signerInfos).toHaveLength(1);
    expect(decoded.digestAlgorithms).toEqual([sha512]);
    expect(decoded.signerInfos[0]!.digestAlgorithm).toEqual(sha512);
    expect(decoded.signerInfos[0]!.signatureAlgorithm).toEqual({ oid: compositeOid });
    expect(decoded.signerInfos[0]!.signature).toHaveLength(2484);
    expect(decoded.signerInfos[0]!.signatureAlgorithm.parameters).toBeUndefined();
    expect(countCmsSignerInfos(der, strictAsn1Codec)).toBe(1);
  });
  it("encodes the signature input as a universal DER SET, not the implicit [0] field", () => {
    const attributes = createPadesSignedAttributes(
      new Uint8Array(32).fill(0x01),
      new Uint8Array(32).fill(0x02),
    );
    const bytes = encodeSignedAttributesForSignature(
      attributes,
      strictAsn1Codec,
    );
    expect(bytes[0]).toBe(0x31);
    expect(
      strictAsn1Codec.decodeDer(bytes, {
        maxBytes: 4096,
        maxDepth: 16,
        maxNodes: 128,
        maxValueLength: 2048,
      }).tagNumber,
    ).toBe(UNIVERSAL.set);
  });

  it("counts CMS SignerInfos inside a zero-padded PDF Contents value", () => {
    const der = encodeCmsSignedData(createSignedData(), strictAsn1Codec);
    const padded = new Uint8Array(der.length + 64);
    padded.set(der);
    expect(countCmsSignerInfos(padded, strictAsn1Codec)).toBe(1);
  });

  it("accepts zero padding but rejects non-zero trailing CMS Contents bytes", () => {
    const der = encodeCmsSignedData(createSignedData(), strictAsn1Codec);
    const padded = new Uint8Array(der.length + 3);
    padded.set(der);
    expect(countCmsSignerInfos(padded, strictAsn1Codec)).toBe(1);
    padded[padded.length - 1] = 0x01;
    expect(() => countCmsSignerInfos(padded, strictAsn1Codec)).toThrow(
      /padding/,
    );
  });

  it("reports missing mandatory signed attributes without throwing", () => {
    const signer = {
      ...createSigner(),
      signedAttributes: Object.freeze([]),
    };
    const result = validatePadesCmsStructure(createSignedData([signer]));
    const diagnosticCodes = result.diagnostics.map((item) => item.code);

    expect(result.valid).toBe(false);
    expect(diagnosticCodes).toContain(
      "CMS_ATTRIBUTE_" + CMS_OIDS.attributeContentType,
    );
    expect(diagnosticCodes).toContain(
      "CMS_ATTRIBUTE_" + CMS_OIDS.attributeMessageDigest,
    );
    expect(diagnosticCodes).toContain(
      "CMS_ATTRIBUTE_" + CMS_OIDS.attributeSigningCertificateV2,
    );
  });

  it("rejects multiple SignerInfos for a single PAdES PDF signature", () => {
    const signer = createSigner();
    const decoded = decodeCmsSignedData(
      encodeCmsSignedData(createSignedData([signer, signer]), strictAsn1Codec),
      strictAsn1Codec,
    );
    const result = validatePadesCmsStructure(decoded);
    expect(result.valid).toBe(false);
    expect(
      result.diagnostics.some((item) => item.code === "CMS_SIGNER_COUNT"),
    ).toBe(true);
  });

  it("rejects a mismatched digestAlgorithms SET and detached-content violations", () => {
    const signer = createSigner();
    const mismatched = {
      ...createSignedData([signer]),
      digestAlgorithms: [{ oid: "2.16.840.1.101.3.4.2.3" }],
      encapContentInfo: {
        contentType: CMS_OIDS.contentTypeData,
        content: Uint8Array.of(1),
      },
    } satisfies CmsSignedData;
    const result = validatePadesCmsStructure(mismatched);
    expect(result.valid).toBe(false);
    expect(result.diagnostics.map((item) => item.code)).toContain(
      "CMS_DIGEST_MISMATCH",
    );
    expect(result.diagnostics.map((item) => item.code)).toContain(
      "CMS_NOT_DETACHED",
    );
  });

  it("rejects unsupported ASN.1 values when encoding OIDs", () => {
    expect(() => encodeObjectIdentifier("1.40.1")).toThrow(
      /Invalid first arcs/,
    );
    expect(() =>
      primitive(UNIVERSAL.objectIdentifier, new Uint8Array()),
    ).not.toThrow();
    expect(() =>
      strictAsn1Codec.encodeDer(
        primitive(UNIVERSAL.objectIdentifier, new Uint8Array()),
      ),
    ).toThrow(/cannot be empty/);
  });
});
