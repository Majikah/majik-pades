import {
  createHash,
  createPublicKey,
  generateKeyPairSync,
  sign as nodeSign,
  verify as nodeVerify,
} from "node:crypto";
import { describe, expect, it } from "vitest";
import { MajikKey, KEY_ALGORITHMS, KeyId } from "@majikah/majik-key";
import { SIGNATURE_HANDLER_REGISTRY } from "@majikah/majik-signature";
import type { CertificateProvider } from "../../../src/core/certificate/certificate-provider.js";
import type { CertificateMetadata } from "../../../src/core/certificate/types.js";
import type {
  TrustProvider,
  TrustValidationInput,
  TrustValidationResult,
} from "../../../src/core/certificate/trust-provider.js";
import type {
  PAdESValidationMaterial,
  PAdESValidationMaterialProvider,
  PAdESValidationMaterialRequest,
} from "../../../src/core/certificate/validation-material-provider.js";
import { DEFAULT_ASN1_LIMITS } from "../../../src/core/asn1/limits.js";
import type {
  KeyProvider,
  SigningKeyReference,
} from "../../../src/core/crypto/key-provider.js";
import type { SignatureProvider } from "../../../src/core/crypto/signer-provider.js";
import {
  embedPdfContents,
  createPdfByteRange,
} from "../../../src/core/pdf/byte-range.js";
import type { PdfBackend } from "../../../src/core/pdf/pdf-backend.js";
import type {
  PdfDocumentSnapshot,
  PdfSignatureFieldOptions,
  PdfDssValidationData,
  PreparedPdfSignature,
} from "../../../src/core/pdf/types.js";
import { PAdESBaselineService } from "../../../src/core/pades/baseline-bb-service.js";
import {
  PAdESLongTermValidationService,
  type PAdESLongTermValidationOptions,
} from "../../../src/core/pades/long-term-validation-service.js";
import { strictAsn1Codec } from "../../../src/core/asn1/strict-codec.js";
import {
  constructed,
  decodeObjectIdentifier,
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
import { RFC3161_OIDS } from "../../../src/core/timestamp/rfc3161.js";
import type { TsaProvider } from "../../../src/core/timestamp/tsa-provider.js";
import { KeyId } from "@majikah/majik-key";
import type {
  PAdESSigner,
  PAdESSignOptions,
} from "../../../src/protocol/v1/types.js";

const keyPair = generateKeyPairSync("ed25519");
const PUBLIC_KEY = new Uint8Array(
  keyPair.publicKey.export({ format: "der", type: "spki" }).subarray(-32),
);
const PUBLIC_KEY_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const COMPOSITE_P256_KEY_ID =
  "pq:composite-ml-dsa-65-ecdsa-p256" as keyof typeof KEY_ALGORITHMS;
const COMPOSITE_P256_KEY_ID_VALUE =
  "pq:composite-ml-dsa-65-ecdsa-p256" as KeyId;
const COMPOSITE_P256_OID = "1.3.6.1.5.5.7.6.45";

const publicKeyObject = createPublicKey({
  key: Buffer.concat([PUBLIC_KEY_SPKI_PREFIX, Buffer.from(PUBLIC_KEY)]),
  format: "der",
  type: "spki",
});
const CERTIFICATE = strictAsn1Codec.encodeDer(
  constructed(UNIVERSAL.sequence, [constructed(UNIVERSAL.sequence, [])]),
);
const ISSUER_DER = strictAsn1Codec.encodeDer(
  constructed(UNIVERSAL.sequence, []),
);

class MemoryPdfBackend implements PdfBackend {
  #prepared: PreparedPdfSignature | undefined;
  #dss = new Map<string, PdfDssValidationData>();

  async appendDssValidationData(
    document: Uint8Array,
    signatureFieldName: string,
    data: PdfDssValidationData,
  ): Promise<Uint8Array> {
    this.#dss.set(signatureFieldName, Object.freeze({
      certificates: Object.freeze(data.certificates.map((value) => new Uint8Array(value))),
      ocspResponses: Object.freeze(data.ocspResponses.map((value) => new Uint8Array(value))),
      crls: Object.freeze(data.crls.map((value) => new Uint8Array(value))),
    }));
    return new Uint8Array(document);
  }

  async readDssValidationData(
    _document: Uint8Array,
    signatureFieldName: string,
  ): Promise<PdfDssValidationData> {
    const data = this.#dss.get(signatureFieldName);
    return Object.freeze({
      certificates: Object.freeze((data?.certificates ?? []).map((value) => new Uint8Array(value))),
      ocspResponses: Object.freeze((data?.ocspResponses ?? []).map((value) => new Uint8Array(value))),
      crls: Object.freeze((data?.crls ?? []).map((value) => new Uint8Array(value))),
    });
  }

  async inspect(document: Uint8Array): Promise<PdfDocumentSnapshot> {
    const prepared = this.#prepared;
    if (!prepared) {
      return Object.freeze({
        pdfVersion: "1.7",
        byteLength: document.length,
        revisionCount: 1,
        encrypted: false,
        signatures: Object.freeze([]),
        fields: Object.freeze([]),
      });
    }
    const tokenStart = prepared.contentsOffset;
    const tokenEnd = tokenStart + prepared.contentsCapacity * 2 + 2;
    const hex = new TextDecoder().decode(
      document.subarray(tokenStart + 1, tokenEnd - 1),
    );
    const contents = new Uint8Array(prepared.contentsCapacity);
    for (let index = 0; index < contents.length; index += 1) {
      contents[index] = Number.parseInt(
        hex.slice(index * 2, index * 2 + 2),
        16,
      );
    }
    return Object.freeze({
      pdfVersion: "1.7",
      byteLength: document.length,
      revisionCount: 1,
      encrypted: false,
      fields: Object.freeze([]),
      signatures: Object.freeze([
        Object.freeze({
          fieldName: prepared.fieldName,
          subFilter: "ETSI.CAdES.detached",
          byteRange: prepared.byteRange,
          contents,
          signerInfoCount: 1,
          revision: 1,
        }),
      ]),
    });
  }

  async prepareIncrementalSignature(
    document: Uint8Array,
    field: PdfSignatureFieldOptions,
    contentsCapacity: number,
  ): Promise<PreparedPdfSignature> {
    if (document.length === 0) throw new TypeError("PDF document is required.");
    const contentsOffset = 16;
    const contentsEnd = contentsOffset + contentsCapacity * 2 + 2;
    const updated = new Uint8Array(contentsEnd + 64);
    updated.set(new TextEncoder().encode("%PDF-1.7\n/Contents "));
    updated.fill(0x30, contentsOffset + 1, contentsEnd - 1);
    updated[contentsOffset] = 0x3c;
    updated[contentsEnd - 1] = 0x3e;
    const byteRange = createPdfByteRange(updated.length, {
      start: contentsOffset,
      end: contentsEnd,
    });
    const prepared = Object.freeze({
      document: updated,
      byteRange,
      contentsOffset,
      contentsCapacity,
      fieldName: field.name,
      revision: 1,
    });
    this.#prepared = prepared;
    return prepared;
  }

  async embedSignature(
    prepared: PreparedPdfSignature,
    cmsSignedData: Uint8Array,
  ): Promise<Uint8Array> {
    return embedPdfContents(
      prepared.document,
      {
        start: prepared.contentsOffset,
        end: prepared.contentsOffset + prepared.contentsCapacity * 2 + 2,
      },
      cmsSignedData,
    );
  }
}

class MemoryCertificateProvider implements CertificateProvider {
  constructor(private readonly keyMatches = true) {}

  async inspect(_certificate: Uint8Array): Promise<CertificateMetadata> {
    return Object.freeze({
      subject: "CN=MajikPAdES Test Signer",
      issuer: "CN=MajikPAdES Test CA",
      serialNumber: Uint8Array.of(1, 2, 3),
      notBefore: new Date("2026-01-01T00:00:00.000Z"),
      notAfter: new Date("2028-01-01T00:00:00.000Z"),
      publicKeyAlgorithm: Object.freeze({ oid: "1.3.101.112" }),
      publicKey: new Uint8Array(PUBLIC_KEY),
      keyUsage: Object.freeze(["digitalSignature"]),
      isCa: false,
      issuerNameDer: new Uint8Array(ISSUER_DER),
      subjectNameDer: new Uint8Array(ISSUER_DER),
      extendedKeyUsage: Object.freeze([RFC3161_OIDS.idKpTimeStamping]),
      extendedKeyUsageCritical: true,
    });
  }

  async matchesPublicKey(
    _certificate: Uint8Array,
    publicKey: Uint8Array,
  ): Promise<boolean> {
    return this.keyMatches && equalBytes(publicKey, PUBLIC_KEY);
  }
}

const keyReference: SigningKeyReference = Object.freeze({
  id: "memory-key",
  keyId: KeyId.ED25519,
});
const keyProvider: KeyProvider = Object.freeze({
  async getPublicKey(_reference: SigningKeyReference): Promise<Uint8Array> {
    return new Uint8Array(PUBLIC_KEY);
  },
  async withPrivateKey<T>(
    _reference: SigningKeyReference,
    use: (privateKey: Uint8Array) => Promise<T>,
  ): Promise<T> {
    const temporary = new Uint8Array(PUBLIC_KEY);
    try {
      return await use(temporary);
    } finally {
      temporary.fill(0);
    }
  },
});

const signatureProvider: SignatureProvider = Object.freeze({
  id: "majik-signature:" + keyReference.keyId,
  algorithm: Object.freeze({ oid: "1.3.101.112" }),
  async sign(
    message: Uint8Array,
    _reference: SigningKeyReference,
  ): Promise<Uint8Array> {
    return new Uint8Array(
      nodeSign(null, Buffer.from(message), keyPair.privateKey),
    );
  },
  async verify(
    message: Uint8Array,
    signature: Uint8Array,
    publicKey: Uint8Array,
  ): Promise<boolean> {
    if (!equalBytes(publicKey, PUBLIC_KEY)) return false;
    return nodeVerify(
      null,
      Buffer.from(message),
      publicKeyObject,
      Buffer.from(signature),
    );
  },
});

const signer: PAdESSigner = Object.freeze({
  certificate: CERTIFICATE,
  provider: signatureProvider,
  keyReference,
  keyProvider,
});

const timestampTrustProvider: TrustProvider = Object.freeze({
  async validate(input: TrustValidationInput) {
    return Object.freeze({
      status: "valid" as const,
      chain: Object.freeze([new Uint8Array(input.certificate)]),
      diagnostics: Object.freeze([]),
    });
  },
});

function digestSha256(value: Uint8Array): Uint8Array {
  return new Uint8Array(createHash("sha256").update(value).digest());
}

function digestSha512(value: Uint8Array): Uint8Array {
  return new Uint8Array(createHash("sha512").update(value).digest());
}

function createTimestampResponse(
  requestDer: Uint8Array,
  signatureValue: Uint8Array,
): Uint8Array {
  const request = strictAsn1Codec.decodeDer(requestDer, DEFAULT_ASN1_LIMITS);
  const requestFields = expectConstructed(
    request,
    0,
    UNIVERSAL.sequence,
    "RFC 3161 TimeStampReq",
  );
  const imprintFields = expectConstructed(
    requestFields[1]!,
    0,
    UNIVERSAL.sequence,
    "RFC 3161 MessageImprint",
  );
  const algorithmFields = expectConstructed(
    imprintFields[0]!,
    0,
    UNIVERSAL.sequence,
    "RFC 3161 MessageImprint AlgorithmIdentifier",
  );
  const digestAlgorithmOid = decodeObjectIdentifier(
    expectPrimitive(
      algorithmFields[0]!,
      0,
      UNIVERSAL.objectIdentifier,
      "RFC 3161 digest algorithm OID",
    ),
  );
  const expectedDigest =
    digestAlgorithmOid === "2.16.840.1.101.3.4.2.3"
      ? digestSha512(signatureValue)
      : digestAlgorithmOid === "2.16.840.1.101.3.4.2.1"
        ? digestSha256(signatureValue)
        : undefined;
  const messageImprint = new Uint8Array(
    expectPrimitive(
      imprintFields[1]!,
      0,
      UNIVERSAL.octetString,
      "RFC 3161 hashedMessage",
    ),
  );
  if (!expectedDigest || !equalBytes(expectedDigest, messageImprint)) {
    throw new TypeError(
      "RFC 3161 request imprint does not cover the raw PDF signature value.",
    );
  }

  const policyOid = decodeObjectIdentifier(
    expectPrimitive(
      requestFields[2]!,
      0,
      UNIVERSAL.objectIdentifier,
      "RFC 3161 requested TSA policy",
    ),
  );
  const encodedNonce = expectPrimitive(
    requestFields[3]!,
    0,
    UNIVERSAL.integer,
    "RFC 3161 request nonce",
  );
  const nonceOffset = encodedNonce.length > 1 && encodedNonce[0] === 0 ? 1 : 0;
  const nonceMagnitude = new Uint8Array(encodedNonce.subarray(nonceOffset));
  const nonce =
    (nonceMagnitude[0]! & 0x80) !== 0
      ? Uint8Array.from([0, ...nonceMagnitude])
      : nonceMagnitude;
  const tstInfo = constructed(UNIVERSAL.sequence, [
    primitive(UNIVERSAL.integer, encodeInteger(1)),
    primitive(UNIVERSAL.objectIdentifier, encodeObjectIdentifier(policyOid)),
    constructed(UNIVERSAL.sequence, [
      constructed(UNIVERSAL.sequence, [
        primitive(
          UNIVERSAL.objectIdentifier,
          encodeObjectIdentifier(digestAlgorithmOid),
        ),
      ]),
      primitive(UNIVERSAL.octetString, messageImprint),
    ]),
    primitive(UNIVERSAL.integer, encodeInteger(9)),
    primitive(24, new TextEncoder().encode("20261228120000Z")),
    primitive(UNIVERSAL.integer, nonce),
  ]);
  const tstInfoDer = strictAsn1Codec.encodeDer(tstInfo);
  const timestampSignedAttributes: readonly CmsAttribute[] = Object.freeze([
    Object.freeze({
      oid: CMS_OIDS.attributeContentType,
      values: Object.freeze([
        primitive(
          UNIVERSAL.objectIdentifier,
          encodeObjectIdentifier(RFC3161_OIDS.contentTypeTstInfo),
        ),
      ]),
    }),
    createMessageDigestAttribute(digestSha512(tstInfoDer)),
    createSigningCertificateV2Attribute(digestSha256(CERTIFICATE)),
  ]);
  const timestampSignedAttributesDer = encodeSignedAttributesForSignature(
    timestampSignedAttributes,
    strictAsn1Codec,
  );
  const timestampSignature = new Uint8Array(
    nodeSign(
      null,
      Buffer.from(timestampSignedAttributesDer),
      keyPair.privateKey,
    ),
  );
  const timestampSignerInfo: CmsSignedData["signerInfos"][number] =
    Object.freeze({
      version: 1,
      signerIdentifier: Object.freeze({
        kind: "issuer-and-serial-number",
        issuer: strictAsn1Codec.decodeDer(ISSUER_DER, DEFAULT_ASN1_LIMITS),
        serialNumber: Uint8Array.of(1, 2, 3),
      }),
      digestAlgorithm: Object.freeze({ oid: "2.16.840.1.101.3.4.2.3" }),
      signedAttributes: timestampSignedAttributes,
      signatureAlgorithm: Object.freeze({ oid: "1.3.101.112" }),
      signature: timestampSignature,
    });
  const timestampSignedData: CmsSignedData = Object.freeze({
    version: 3,
    digestAlgorithms: Object.freeze([
      Object.freeze({ oid: "2.16.840.1.101.3.4.2.3" }),
    ]),
    encapContentInfo: Object.freeze({
      contentType: RFC3161_OIDS.contentTypeTstInfo,
      content: tstInfoDer,
    }),
    certificates: Object.freeze([
      strictAsn1Codec.decodeDer(CERTIFICATE, DEFAULT_ASN1_LIMITS),
    ]),
    signerInfos: Object.freeze([timestampSignerInfo]),
  });
  const timestampTokenDer = encodeCmsSignedData(
    timestampSignedData,
    strictAsn1Codec,
  );
  const response = constructed(UNIVERSAL.sequence, [
    constructed(UNIVERSAL.sequence, [primitive(10, Uint8Array.of(0))]),
    strictAsn1Codec.decodeDer(timestampTokenDer, DEFAULT_ASN1_LIMITS),
  ]);
  return strictAsn1Codec.encodeDer(response);
}
const signOptions: PAdESSignOptions = Object.freeze({
  profile: "B-B",
  field: Object.freeze({
    name: "Signature1",
    page: 0,
    rect: Object.freeze([0, 0, 100, 40] as const),
  }),
  contentsCapacity: 2048,
});

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  return left.every((value, index) => value === right[index]);
}

describe("PAdES Baseline B-B service", () => {
  it("creates detached one-SignerInfo CMS and verifies the PDF ByteRange", async () => {
    const backend = new MemoryPdfBackend();
    const service = new PAdESBaselineService(
      backend,
      new MemoryCertificateProvider(),
      {
        now: () => new Date("2026-12-28T00:00:00.000Z"),
      },
    );
    const signed = await service.sign(
      new TextEncoder().encode("%PDF-1.7\n"),
      signer,
      signOptions,
    );

    expect(signed.profile).toBe("B-B");
    expect(signed.signatureFieldName).toBe("Signature1");
    expect(signed.signatureAlgorithm.oid).toBe("1.3.101.112");
    // RFC 8419 requires SHA-512 for Ed25519 CMS signed attributes.
    expect(signed.digestAlgorithm.oid).toBe("2.16.840.1.101.3.4.2.3");

    const reports = await service.verify(signed.document, {
      signatureProviders: [signatureProvider],
    });
    expect(reports).toHaveLength(1);
    expect(reports[0]?.pdfIntegrity).toBe("valid");
    expect(reports[0]?.cryptographicSignature).toBe("valid");
    expect(reports[0]?.profileConformance).toBe("valid");
    expect(reports[0]?.certificatePath).toBe("indeterminate");
    expect(reports[0]?.overall).toBe("valid");
  });


  it.skipIf(
    !KEY_ALGORITHMS[COMPOSITE_P256_KEY_ID] ||
    !SIGNATURE_HANDLER_REGISTRY.get(COMPOSITE_P256_KEY_ID),
  )(
    "signs and verifies the ETSI-recommended composite P-256 PDF through one CMS SignerInfo",
    async () => {
      const account = await MajikKey.create(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        "Phase7-Composite-Test-Passphrase-2026!",
        "phase-7-composite-p256",
        { keys: [COMPOSITE_P256_KEY_ID_VALUE] },
      );
      const keypair = account.getKeypair(COMPOSITE_P256_KEY_ID_VALUE);
      const handler = SIGNATURE_HANDLER_REGISTRY.require(COMPOSITE_P256_KEY_ID);
      const reference: SigningKeyReference = Object.freeze({
        id: "phase-7-composite-p256-key",
        keyId: COMPOSITE_P256_KEY_ID_VALUE,
      });
      const compositeKeyProvider: KeyProvider = Object.freeze({
        async getPublicKey(): Promise<Uint8Array> {
          return new Uint8Array(keypair.public);
        },
        async withPrivateKey<T>(
          _reference: SigningKeyReference,
          use: (privateKey: Uint8Array) => Promise<T>,
        ): Promise<T> {
          const temporary = new Uint8Array(keypair.private);
          try {
            return await use(temporary);
          } finally {
            temporary.fill(0);
          }
        },
      });
      const compositeProvider: SignatureProvider = Object.freeze({
        id: "majik-signature:" + COMPOSITE_P256_KEY_ID,
        algorithm: Object.freeze({ oid: COMPOSITE_P256_OID }),
        async sign(
          message: Uint8Array,
          keyReference: SigningKeyReference,
        ): Promise<Uint8Array> {
          return compositeKeyProvider.withPrivateKey(
            keyReference,
            (privateKey) => handler.sign({ message, privateKey }),
          );
        },
        async verify(
          message: Uint8Array,
          signature: Uint8Array,
          publicKey: Uint8Array,
        ): Promise<boolean> {
          return handler.verify({ message, signature, publicKey });
        },
      });
      const compositeCertificateProvider: CertificateProvider = Object.freeze({
        async inspect(_certificate: Uint8Array): Promise<CertificateMetadata> {
          return Object.freeze({
            subject: "CN=MajikPAdES Composite Test Signer",
            issuer: "CN=MajikPAdES Composite Test CA",
            serialNumber: Uint8Array.of(7, 0, 7),
            notBefore: new Date("2026-01-01T00:00:00.000Z"),
            notAfter: new Date("2028-01-01T00:00:00.000Z"),
            publicKeyAlgorithm: Object.freeze({ oid: COMPOSITE_P256_OID }),
            publicKey: new Uint8Array(keypair.public),
            keyUsage: Object.freeze(["digitalSignature"]),
            isCa: false,
            issuerNameDer: new Uint8Array(ISSUER_DER),
            subjectNameDer: new Uint8Array(ISSUER_DER),
            extendedKeyUsage: Object.freeze([]),
            extendedKeyUsageCritical: false,
          });
        },
        async matchesPublicKey(
          _certificate: Uint8Array,
          publicKey: Uint8Array,
        ): Promise<boolean> {
          return equalBytes(publicKey, keypair.public);
        },
      });
      const compositeSigner: PAdESSigner = Object.freeze({
        certificate: new Uint8Array(CERTIFICATE),
        provider: compositeProvider,
        keyReference: reference,
        keyProvider: compositeKeyProvider,
      });
      const backend = new MemoryPdfBackend();
      const service = new PAdESBaselineService(
        backend,
        compositeCertificateProvider,
        { now: () => new Date("2026-12-28T00:00:00.000Z") },
      );
      try {
        const signed = await service.sign(
          new TextEncoder().encode("%PDF-1.7\n"),
          compositeSigner,
          signOptions,
        );
        expect(signed.signatureAlgorithm).toEqual({ oid: COMPOSITE_P256_OID });
        expect(signed.digestAlgorithm.oid).toBe("2.16.840.1.101.3.4.2.3");

        const snapshot = await backend.inspect(signed.document);
        expect(snapshot.signatures).toHaveLength(1);
        expect(snapshot.signatures[0]?.signerInfoCount).toBe(1);

        const reports = await service.verify(signed.document, {
          signatureProviders: [compositeProvider],
        });
        expect(reports).toHaveLength(1);
        expect(reports[0]?.pdfIntegrity).toBe("valid");
        expect(reports[0]?.cryptographicSignature).toBe("valid");
        expect(reports[0]?.profileConformance).toBe("valid");
        expect(reports[0]?.overall).toBe("valid");
      } finally {
        account.lock();
      }
    },
  );

  it("detects changes to bytes covered by the PDF ByteRange", async () => {
    const backend = new MemoryPdfBackend();
    const service = new PAdESBaselineService(
      backend,
      new MemoryCertificateProvider(),
      {
        now: () => new Date("2026-12-28T00:00:00.000Z"),
      },
    );
    const signed = await service.sign(
      new TextEncoder().encode("%PDF-1.7\n"),
      signer,
      signOptions,
    );
    const modified = new Uint8Array(signed.document);
    modified[5] = modified[5]! ^ 0x01;

    const reports = await service.verify(modified, {
      signatureProviders: [signatureProvider],
    });
    expect(reports[0]?.pdfIntegrity).toBe("invalid");
    expect(reports[0]?.overall).toBe("invalid");
  });

  it("rejects a certificate that does not match the selected Majik Key", async () => {
    const backend = new MemoryPdfBackend();
    const service = new PAdESBaselineService(
      backend,
      new MemoryCertificateProvider(false),
      {
        now: () => new Date("2026-12-28T00:00:00.000Z"),
      },
    );
    await expect(
      service.sign(new TextEncoder().encode("%PDF-1.7\n"), signer, signOptions),
    ).rejects.toThrow(/does not match/);
  });

  it("requires explicit RFC 3161 settings for B-T signing", async () => {
    const service = new PAdESBaselineService(
      new MemoryPdfBackend(),
      new MemoryCertificateProvider(),
      {
        now: () => new Date("2026-12-28T00:00:00.000Z"),
      },
    );
    await expect(
      service.sign(new TextEncoder().encode("%PDF-1.7\n"), signer, {
        ...signOptions,
        profile: "B-T",
      }),
    ).rejects.toThrow(/requires an explicit RFC 3161 TSA/);
  });

  it("embeds and verifies a trusted RFC 3161 signature timestamp for B-T", async () => {
    let capturedSignature: Uint8Array | undefined;
    const capturingSignerProvider: SignatureProvider = Object.freeze({
      ...signatureProvider,
      async sign(
        message: Uint8Array,
        reference: SigningKeyReference,
      ): Promise<Uint8Array> {
        capturedSignature = await signatureProvider.sign(message, reference);
        return new Uint8Array(capturedSignature);
      },
    });
    const timestampedSigner: PAdESSigner = Object.freeze({
      ...signer,
      provider: capturingSignerProvider,
    });
    const tsaRequests: Uint8Array[] = [];
    const tsaProvider: TsaProvider = Object.freeze({
      async timestamp(requestDer: Uint8Array): Promise<Uint8Array> {
        tsaRequests.push(new Uint8Array(requestDer));
        if (tsaRequests.length === 1) {
          throw new Error("Temporary TSA transport failure.");
        }
        if (!capturedSignature) {
          throw new TypeError(
            "The PDF signature value must exist before the TSA request.",
          );
        }
        return createTimestampResponse(requestDer, capturedSignature);
      },
    });
    const service = new PAdESBaselineService(
      new MemoryPdfBackend(),
      new MemoryCertificateProvider(),
      { now: () => new Date("2026-12-28T00:00:00.000Z") },
    );
    const timestampOptions = Object.freeze({
      tsaProvider,
      signatureProviders: Object.freeze([signatureProvider]),
      trustProvider: timestampTrustProvider,
      trustAnchors: Object.freeze([new Uint8Array(CERTIFICATE)]),
      policyOid: "1.2.3.4.5",
      timeoutMs: 5000,
      maxAttempts: 2,
    });
    const options: PAdESSignOptions = Object.freeze({
      ...signOptions,
      profile: "B-T",
      timestamp: timestampOptions,
    });

    const signed = await service.sign(
      new TextEncoder().encode("%PDF-1.7\\n"),
      timestampedSigner,
      options,
    );
    expect(signed.profile).toBe("B-T");
    expect(tsaRequests).toHaveLength(2);
    expect(tsaRequests[0]).not.toEqual(tsaRequests[1]);

    const reports = await service.verify(signed.document, {
      signatureProviders: [capturingSignerProvider],
      timestampSignatureProviders: [signatureProvider],
      timestampTrustProvider,
      timestampTrustAnchors: [CERTIFICATE],
    });
    expect(reports).toHaveLength(1);
    expect(reports[0]?.profileId).toBe("B-T");
    expect(reports[0]?.timestamp).toBe("valid");
    expect(reports[0]?.profileConformance).toBe("valid");
    expect(reports[0]?.overall).toBe("valid");
  });

  it("augments a valid B-T signature with validated B-LT evidence and verifies the DSS result", async () => {
    let capturedSignature: Uint8Array | undefined;
    const capturingSignerProvider: SignatureProvider = Object.freeze({
      ...signatureProvider,
      async sign(message: Uint8Array, reference: SigningKeyReference): Promise<Uint8Array> {
        capturedSignature = await signatureProvider.sign(message, reference);
        return new Uint8Array(capturedSignature);
      },
    });
    const timestampedSigner: PAdESSigner = Object.freeze({
      ...signer,
      provider: capturingSignerProvider,
    });
    const backend = new MemoryPdfBackend();
    const certificates = new MemoryCertificateProvider();
    const baseline = new PAdESBaselineService(
      backend,
      certificates,
      { now: () => new Date("2026-12-28T00:00:00.000Z") },
    );
    const tsaProvider: TsaProvider = Object.freeze({
      async timestamp(requestDer: Uint8Array): Promise<Uint8Array> {
        if (!capturedSignature) {
          throw new TypeError("The PDF signature value must exist before the TSA request.");
        }
        return createTimestampResponse(requestDer, capturedSignature);
      },
    });
    const trustValidationTimes: string[] = [];
    const trustProvider: TrustProvider = Object.freeze({
      async validate(input: TrustValidationInput): Promise<TrustValidationResult> {
        trustValidationTimes.push(input.validationTime.toISOString());
        return Object.freeze({
          status: "valid",
          chain: Object.freeze([new Uint8Array(input.certificate)]),
          diagnostics: Object.freeze([]),
          revocationStatus: "good",
        });
      },
    });
    const evidence = Uint8Array.of(0x30, 0x00);
    const validationMaterialProvider: PAdESValidationMaterialProvider = Object.freeze({
      async acquire(_input: PAdESValidationMaterialRequest): Promise<PAdESValidationMaterial> {
        return Object.freeze({
          certificates: Object.freeze([]),
          ocspResponses: Object.freeze([new Uint8Array(evidence)]),
          crls: Object.freeze([]),
        });
      },
    });
    const options: PAdESLongTermValidationOptions = Object.freeze({
      signatureProviders: Object.freeze([capturingSignerProvider]),
      timestampSignatureProviders: Object.freeze([signatureProvider]),
      trustProvider,
      trustAnchors: Object.freeze([new Uint8Array(CERTIFICATE)]),
      timestampTrustProvider: trustProvider,
      timestampTrustAnchors: Object.freeze([new Uint8Array(CERTIFICATE)]),
      validationMaterialProvider,
    });
    const signed = await baseline.sign(
      new TextEncoder().encode("%PDF-1.7\\n"),
      timestampedSigner,
      Object.freeze({
        ...signOptions,
        profile: "B-T",
        timestamp: Object.freeze({
          tsaProvider,
          signatureProviders: Object.freeze([signatureProvider]),
          trustProvider,
          trustAnchors: Object.freeze([new Uint8Array(CERTIFICATE)]),
          policyOid: "1.2.3.4.5",
          timeoutMs: 5000,
          maxAttempts: 1,
        }),
      }),
    );
    const service = new PAdESLongTermValidationService(backend, certificates, baseline);
    const augmented = await service.augment(signed.document, options);
    expect(augmented.profile).toBe("B-LT");
    expect(augmented.signatures).toHaveLength(1);
    expect(augmented.signatures[0]?.ocspResponseCount).toBe(1);
    const reports = await service.verify(augmented.document, options);
    expect(trustValidationTimes).toContain("2026-12-28T12:00:00.000Z");
    expect(reports).toHaveLength(1);
    expect(reports[0]?.profileId).toBe("B-LT");
    expect(reports[0]?.certificatePath).toBe("valid");
    expect(reports[0]?.revocation).toBe("valid");
    expect(reports[0]?.profileConformance).toBe("valid");
    expect(reports[0]?.overall).toBe("valid");
  });

  it("fails B-T closed when the TSA exceeds its configured timeout", async () => {
    const neverResponds: TsaProvider = Object.freeze({
      async timestamp(_requestDer: Uint8Array): Promise<Uint8Array> {
        return new Promise<Uint8Array>(() => {});
      },
    });
    const service = new PAdESBaselineService(
      new MemoryPdfBackend(),
      new MemoryCertificateProvider(),
      { now: () => new Date("2026-12-28T00:00:00.000Z") },
    );
    const options: PAdESSignOptions = Object.freeze({
      ...signOptions,
      profile: "B-T",
      timestamp: Object.freeze({
        tsaProvider: neverResponds,
        signatureProviders: Object.freeze([signatureProvider]),
        trustProvider: timestampTrustProvider,
        trustAnchors: Object.freeze([new Uint8Array(CERTIFICATE)]),
        timeoutMs: 100,
        maxAttempts: 1,
      }),
    });
    await expect(
      service.sign(new TextEncoder().encode("%PDF-1.7\\n"), signer, options),
    ).rejects.toThrow(/timed out/);
  });
});
