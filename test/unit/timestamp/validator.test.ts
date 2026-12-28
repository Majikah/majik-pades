import {
  createHash,
  createPublicKey,
  generateKeyPairSync,
  sign as nodeSign,
  verify as nodeVerify,
} from "node:crypto";
import { describe, expect, it } from "vitest";
import { DEFAULT_ASN1_LIMITS } from "../../../src/core/asn1/limits.js";
import type { CertificateProvider } from "../../../src/core/certificate/certificate-provider.js";
import type { CertificateMetadata } from "../../../src/core/certificate/types.js";
import type {
  TrustProvider,
  TrustValidationInput,
} from "../../../src/core/certificate/trust-provider.js";
import { strictAsn1Codec } from "../../../src/core/asn1/strict-codec.js";
import {
  constructed,
  encodeInteger,
  encodeObjectIdentifier,
  expectConstructed,
  expectPrimitive,
  primitive,
  UNIVERSAL,
} from "../../../src/core/cms/asn1-helpers.js";
import {
  createMessageDigestAttribute,
  createSigningCertificateV2Attribute,
  encodeSignedAttributesForSignature,
} from "../../../src/core/cms/attributes.js";
import { encodeCmsSignedData } from "../../../src/core/cms/codec.js";
import {
  CMS_OIDS,
  type CmsAttribute,
  type CmsSignedData,
} from "../../../src/core/cms/types.js";
import type { SignatureProvider } from "../../../src/core/crypto/signer-provider.js";
import {
  createTimeStampRequest,
  RFC3161_OIDS,
} from "../../../src/core/timestamp/rfc3161.js";
import { validateTimeStampToken } from "../../../src/core/timestamp/validator.js";

const SHA256_OID = "2.16.840.1.101.3.4.2.1";
const SHA512_OID = "2.16.840.1.101.3.4.2.3";
const ED25519_OID = "1.3.101.112";
const POLICY_OID = "1.2.3.4.5";
const ISSUER_DER = strictAsn1Codec.encodeDer(
  constructed(UNIVERSAL.sequence, []),
);
const TSA_CERTIFICATE = strictAsn1Codec.encodeDer(
  constructed(UNIVERSAL.sequence, [
    constructed(UNIVERSAL.sequence, [
      primitive(UNIVERSAL.integer, encodeInteger(1)),
    ]),
  ]),
);
const tsaKeyPair = generateKeyPairSync("ed25519");
const TSA_PUBLIC_KEY_SPKI = new Uint8Array(
  tsaKeyPair.publicKey.export({ format: "der", type: "spki" }),
);
const TSA_PUBLIC_KEY = new Uint8Array(
  TSA_PUBLIC_KEY_SPKI.subarray(TSA_PUBLIC_KEY_SPKI.length - 32),
);
const TSA_PUBLIC_KEY_OBJECT = createPublicKey({
  key: Buffer.concat([
    Buffer.from("302a300506032b6570032100", "hex"),
    Buffer.from(TSA_PUBLIC_KEY),
  ]),
  format: "der",
  type: "spki",
});

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) {
    difference |= left[index]! ^ right[index]!;
  }
  return difference === 0;
}

function sha256(bytes: Uint8Array): Uint8Array {
  return new Uint8Array(createHash("sha256").update(bytes).digest());
}

function sha512(bytes: Uint8Array): Uint8Array {
  return new Uint8Array(createHash("sha512").update(bytes).digest());
}

const tsaSignatureProvider: SignatureProvider = Object.freeze({
  id: "test-tsa-ed25519",
  algorithm: Object.freeze({ oid: ED25519_OID }),
  async sign(message: Uint8Array): Promise<Uint8Array> {
    return new Uint8Array(
      nodeSign(null, Buffer.from(message), tsaKeyPair.privateKey),
    );
  },
  async verify(
    message: Uint8Array,
    signature: Uint8Array,
    publicKey: Uint8Array,
  ): Promise<boolean> {
    if (!equalBytes(publicKey, TSA_PUBLIC_KEY)) return false;
    return nodeVerify(
      null,
      Buffer.from(message),
      TSA_PUBLIC_KEY_OBJECT,
      Buffer.from(signature),
    );
  },
});

const certificateProvider: CertificateProvider = Object.freeze({
  async inspect(_certificate: Uint8Array): Promise<CertificateMetadata> {
    return Object.freeze({
      subject: "CN=MajikPAdES Test TSA",
      issuer: "CN=MajikPAdES Test TSA CA",
      serialNumber: Uint8Array.of(7),
      notBefore: new Date("2026-01-01T00:00:00.000Z"),
      notAfter: new Date("2028-01-01T00:00:00.000Z"),
      publicKeyAlgorithm: Object.freeze({ oid: ED25519_OID }),
      publicKey: new Uint8Array(TSA_PUBLIC_KEY),
      keyUsage: Object.freeze(["digitalSignature"]),
      isCa: false,
      issuerNameDer: new Uint8Array(ISSUER_DER),
      subjectNameDer: new Uint8Array(ISSUER_DER),
      extendedKeyUsage: Object.freeze([RFC3161_OIDS.idKpTimeStamping]),
      extendedKeyUsageCritical: true,
    });
  },
  async matchesPublicKey(
    _certificate: Uint8Array,
    publicKey: Uint8Array,
  ): Promise<boolean> {
    return equalBytes(publicKey, TSA_PUBLIC_KEY);
  },
});

const trustProvider: TrustProvider = Object.freeze({
  async validate(input: TrustValidationInput) {
    return Object.freeze({
      status: "valid" as const,
      chain: Object.freeze([new Uint8Array(input.certificate)]),
      diagnostics: Object.freeze([]),
    });
  },
});

function createTstInfo(
  signatureValue: Uint8Array,
  requestNonce: Uint8Array,
): Uint8Array {
  const messageImprint = constructed(UNIVERSAL.sequence, [
    constructed(UNIVERSAL.sequence, [
      primitive(UNIVERSAL.objectIdentifier, encodeObjectIdentifier(SHA256_OID)),
    ]),
    primitive(UNIVERSAL.octetString, sha256(signatureValue)),
  ]);
  const tstInfo = constructed(UNIVERSAL.sequence, [
    primitive(UNIVERSAL.integer, encodeInteger(1)),
    primitive(UNIVERSAL.objectIdentifier, encodeObjectIdentifier(POLICY_OID)),
    messageImprint,
    primitive(UNIVERSAL.integer, encodeInteger(77)),
    primitive(24, new TextEncoder().encode("20261228120000Z")),
    primitive(UNIVERSAL.integer, requestNonce),
  ]);
  return strictAsn1Codec.encodeDer(tstInfo);
}

async function createToken(
  signatureValue: Uint8Array,
  requestNonce: Uint8Array,
): Promise<Uint8Array> {
  const tstInfoDer = createTstInfo(signatureValue, requestNonce);
  const signedAttributes: readonly CmsAttribute[] = Object.freeze([
    Object.freeze({
      oid: CMS_OIDS.attributeContentType,
      values: Object.freeze([
        primitive(
          UNIVERSAL.objectIdentifier,
          encodeObjectIdentifier(RFC3161_OIDS.contentTypeTstInfo),
        ),
      ]),
    }),
    createMessageDigestAttribute(sha512(tstInfoDer)),
    createSigningCertificateV2Attribute(sha256(TSA_CERTIFICATE)),
  ]);
  const signedAttributeBytes = encodeSignedAttributesForSignature(
    signedAttributes,
    strictAsn1Codec,
  );
  const signature = new Uint8Array(
    nodeSign(null, Buffer.from(signedAttributeBytes), tsaKeyPair.privateKey),
  );
  const signerInfo: CmsSignedData["signerInfos"][number] = Object.freeze({
    version: 1,
    signerIdentifier: Object.freeze({
      kind: "issuer-and-serial-number",
      issuer: strictAsn1Codec.decodeDer(ISSUER_DER, DEFAULT_ASN1_LIMITS),
      serialNumber: Uint8Array.of(7),
    }),
    digestAlgorithm: Object.freeze({ oid: SHA512_OID }),
    signedAttributes,
    signatureAlgorithm: Object.freeze({ oid: ED25519_OID }),
    signature,
  });
  const data: CmsSignedData = Object.freeze({
    version: 3,
    digestAlgorithms: Object.freeze([Object.freeze({ oid: SHA512_OID })]),
    encapContentInfo: Object.freeze({
      contentType: RFC3161_OIDS.contentTypeTstInfo,
      content: tstInfoDer,
    }),
    certificates: Object.freeze([
      strictAsn1Codec.decodeDer(TSA_CERTIFICATE, DEFAULT_ASN1_LIMITS),
    ]),
    signerInfos: Object.freeze([signerInfo]),
  });
  return encodeCmsSignedData(data, strictAsn1Codec);
}

function createRequest(signatureValue: Uint8Array) {
  return createTimeStampRequest({
    digestAlgorithmOid: SHA256_OID,
    messageImprint: sha256(signatureValue),
    policyOid: POLICY_OID,
    nonce: new Uint8Array(16).fill(0x33),
  });
}

describe("RFC 3161 TimeStampToken validation", () => {
  it("validates the raw signature imprint, nonce, policy, TSA signature, and explicit trust path", async () => {
    const signatureValue = Uint8Array.of(0x10, 0x20, 0x30, 0x40);
    const request = createRequest(signatureValue);
    const token = await createToken(signatureValue, request.nonce);
    const result = await validateTimeStampToken(token, signatureValue, {
      signatureProviders: [tsaSignatureProvider],
      certificateProvider,
      trustProvider,
      trustAnchors: [TSA_CERTIFICATE],
      expectedRequest: request,
    });

    expect(result.status).toBe("valid");
    expect(result.policyOid).toBe(POLICY_OID);
    expect(result.generationTime?.toISOString()).toBe(
      "2026-12-28T12:00:00.000Z",
    );
    expect(result.tsaCertificate).toEqual(TSA_CERTIFICATE);
  });

  it("validates a PDF document timestamp against its ByteRange imprint rather than SignerInfo.signature", async () => {
    const documentRevision = Uint8Array.of(0x25, 0x50, 0x44, 0x46, 0x2d, 0x32, 0x2e, 0x30);
    const signatureValue = Uint8Array.of(0x10, 0x20, 0x30, 0x40);
    const request = createRequest(documentRevision);
    const token = await createToken(documentRevision, request.nonce);
    const revocationEvidence = Object.freeze([Uint8Array.of(0x30, 0x00)]);
    let forwardedEvidence: readonly Uint8Array[] | undefined;
    const recordingTrustProvider: TrustProvider = Object.freeze({
      async validate(input: TrustValidationInput) {
        forwardedEvidence = input.revocationEvidence;
        return trustProvider.validate(input);
      },
    });
    const result = await validateTimeStampToken(token, signatureValue, {
      signatureProviders: [tsaSignatureProvider],
      certificateProvider,
      trustProvider: recordingTrustProvider,
      trustAnchors: [TSA_CERTIFICATE],
      expectedRequest: request,
      messageImprintTarget: documentRevision,
      revocationEvidence,
    });

    expect(result.status).toBe("valid");
    expect(result.tsaCertificate).toEqual(TSA_CERTIFICATE);
    expect(result.certificateChain).toEqual([TSA_CERTIFICATE]);
    expect(result.embeddedCertificates).toEqual([TSA_CERTIFICATE]);
    expect(forwardedEvidence).toEqual(revocationEvidence);
  });

  it("rejects a token whose imprint does not cover the supplied signature octets", async () => {
    const signatureValue = Uint8Array.of(0x10, 0x20, 0x30, 0x40);
    const request = createRequest(signatureValue);
    const token = await createToken(signatureValue, request.nonce);
    const result = await validateTimeStampToken(
      token,
      Uint8Array.of(0x10, 0x20, 0x30, 0x41),
      {
        signatureProviders: [tsaSignatureProvider],
        certificateProvider,
        trustProvider,
        trustAnchors: [TSA_CERTIFICATE],
        expectedRequest: request,
      },
    );
    expect(result.status).toBe("invalid");
    expect(
      result.diagnostics.some((item) => item.code === "RFC3161_TOKEN_INVALID"),
    ).toBe(true);
  });

  it("does not treat a valid CMS signature as trusted without explicit TSA path inputs", async () => {
    const signatureValue = Uint8Array.of(0x10, 0x20, 0x30);
    const request = createRequest(signatureValue);
    const token = await createToken(signatureValue, request.nonce);
    const result = await validateTimeStampToken(token, signatureValue, {
      signatureProviders: [tsaSignatureProvider],
      certificateProvider,
      expectedRequest: request,
    });
    expect(result.status).toBe("indeterminate");
    expect(
      result.diagnostics.some(
        (item) => item.code === "TSA_TRUST_INPUTS_MISSING",
      ),
    ).toBe(true);
  });

  it("rejects a response with the wrong request nonce", async () => {
    const signatureValue = Uint8Array.of(1, 2, 3);
    const request = createRequest(signatureValue);
    const token = await createToken(
      signatureValue,
      new Uint8Array(16).fill(0x44),
    );
    const result = await validateTimeStampToken(token, signatureValue, {
      signatureProviders: [tsaSignatureProvider],
      certificateProvider,
      trustProvider,
      trustAnchors: [TSA_CERTIFICATE],
      expectedRequest: request,
    });
    expect(result.status).toBe("invalid");
  });
  it("reports TSA trust-provider failures as indeterminate", async () => {
    const signatureValue = Uint8Array.of(0x21, 0x22, 0x23);
    const request = createRequest(signatureValue);
    const token = await createToken(signatureValue, request.nonce);
    const unavailableTrustProvider: TrustProvider = Object.freeze({
      async validate() {
        throw new Error("trust service unavailable");
      },
    });
    const result = await validateTimeStampToken(token, signatureValue, {
      signatureProviders: [tsaSignatureProvider],
      certificateProvider,
      trustProvider: unavailableTrustProvider,
      trustAnchors: [TSA_CERTIFICATE],
      expectedRequest: request,
    });
    expect(result.status).toBe("indeterminate");
    expect(
      result.diagnostics.some(
        (item) => item.code === "TSA_TRUST_PROVIDER_ERROR",
      ),
    ).toBe(true);
  });
});
