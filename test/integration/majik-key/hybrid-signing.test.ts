import { describe, expect, it, vi } from "vitest";
import { MajikKey, KeyId } from "@majikah/majik-key";
import {
  constructed,
  encodeInteger,
  primitive,
  UNIVERSAL,
} from "../../../src/core/cms/asn1-helpers.js";
import { strictAsn1Codec } from "../../../src/core/asn1/strict-codec.js";
import { DEFAULT_ASN1_LIMITS } from "../../../src/core/asn1/limits.js";
import {
  decodeObjectIdentifier,
  expectConstructed,
  expectPrimitive,
} from "../../../src/core/cms/asn1-helpers.js";
import { createPAdESCertificateSigningRequest } from "../../../src/core/certificate/certificate-request.js";
import { MajikKeyAdapter } from "../../../src/adapters/majik-key/key-provider.js";
import { MajikSignatureAdapter } from "../../../src/adapters/majik-signature/signer-provider.js";
import { ALGORITHM_IDENTIFIER_REGISTRY } from "../../../src/core/crypto/algorithm-registry.js";
import {
  createPdfByteRange,
  embedPdfContents,
} from "../../../src/core/pdf/byte-range.js";
import type { CertificateProvider } from "../../../src/core/certificate/certificate-provider.js";
import type { CertificateMetadata } from "../../../src/core/certificate/types.js";
import type { PdfBackend } from "../../../src/core/pdf/pdf-backend.js";
import type {
  PdfDocumentSnapshot,
  PdfSignatureFieldOptions,
  PdfSignatureSnapshot,
  PreparedPdfSignature,
} from "../../../src/core/pdf/types.js";
import { PAdESHybridSigningService } from "../../../src/core/pades/hybrid-signing-service.js";
import { MajikPAdESV1 } from "../../../src/protocol/v1/handler.js";

const TEST_MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const OTHER_TEST_MNEMONIC =
  "legal winner thank year wave sausage worth useful legal winner thank yellow";
const TEST_PASSPHRASE = "PAdES-Hybrid-Integration-Test-2026!";
const TEST_NOW = new Date("2026-12-28T00:00:00.000Z");
const TEST_ISSUER_DER = strictAsn1Codec.encodeDer(
  constructed(UNIVERSAL.sequence, []),
);
const PDF_HEADER = new TextEncoder().encode("%PDF-1.7\n%%EOF\n");

interface StoredSignature {
  readonly snapshot: PdfSignatureSnapshot;
}

/**
 * Deterministic append-only test backend that preserves each prepared revision.
 * It exercises the PAdES ByteRange/CMS pipeline without claiming real-PDF parser
 * or third-party reader interoperability.
 */
class MultiRevisionMemoryPdfBackend implements PdfBackend {
  readonly #signatures: StoredSignature[] = [];
  readonly #fields: PdfSignatureFieldOptions[] = [];
  #pending: PreparedPdfSignature | undefined;

  async inspect(document: Uint8Array): Promise<PdfDocumentSnapshot> {
    return Object.freeze({
      pdfVersion: "1.7",
      byteLength: document.length,
      revisionCount: 1 + this.#signatures.length,
      encrypted: false,
      signatures: Object.freeze(
        this.#signatures.map((item) => item.snapshot),
      ),
      fields: Object.freeze([...this.#fields]),
    });
  }

  async prepareIncrementalSignature(
    document: Uint8Array,
    field: PdfSignatureFieldOptions,
    contentsCapacity: number,
  ): Promise<PreparedPdfSignature> {
    const prefix = new TextEncoder().encode(
      "\n% MajikPAdES signature field: " + field.name + "\n/Contents ",
    );
    const contentsOffset = document.length + prefix.length;
    const contentsEnd = contentsOffset + contentsCapacity * 2 + 2;
    const suffix = new TextEncoder().encode("\n%%EOF\n");
    const updated = new Uint8Array(contentsEnd + suffix.length);
    updated.set(document);
    updated.set(prefix, document.length);
    updated[contentsOffset] = 0x3c;
    updated.fill(0x30, contentsOffset + 1, contentsEnd - 1);
    updated[contentsEnd - 1] = 0x3e;
    updated.set(suffix, contentsEnd);

    const prepared: PreparedPdfSignature = Object.freeze({
      document: updated,
      byteRange: createPdfByteRange(updated.length, {
        start: contentsOffset,
        end: contentsEnd,
      }),
      contentsOffset,
      contentsCapacity,
      fieldName: field.name,
      revision: 2 + this.#signatures.length,
    });
    this.#pending = prepared;
    this.#fields.push(Object.freeze({ ...field }));
    return prepared;
  }

  async embedSignature(
    prepared: PreparedPdfSignature,
    cmsSignedData: Uint8Array,
  ): Promise<Uint8Array> {
    if (this.#pending !== prepared) {
      throw new TypeError("The prepared PDF revision is not the current pending revision.");
    }
    const contentsEnd =
      prepared.contentsOffset + prepared.contentsCapacity * 2 + 2;
    const updated = embedPdfContents(
      prepared.document,
      { start: prepared.contentsOffset, end: contentsEnd },
      cmsSignedData,
    );
    const hex = new TextDecoder().decode(
      updated.subarray(prepared.contentsOffset + 1, contentsEnd - 1),
    );
    const contents = new Uint8Array(prepared.contentsCapacity);
    for (let index = 0; index < contents.length; index += 1) {
      contents[index] = Number.parseInt(
        hex.slice(index * 2, index * 2 + 2),
        16,
      );
    }
    this.#signatures.push({
      snapshot: Object.freeze({
        fieldName: prepared.fieldName,
        subFilter: "ETSI.CAdES.detached",
        byteRange: prepared.byteRange,
        contents,
        signerInfoCount: 1,
        revision: prepared.revision,
      }),
    });
    this.#pending = undefined;
    return updated;
  }
}

interface CertificateBinding {
  readonly der: Uint8Array;
  readonly metadata: CertificateMetadata;
}

class HybridTestCertificateProvider implements CertificateProvider {
  readonly #bindings: readonly CertificateBinding[];

  constructor(bindings: readonly CertificateBinding[]) {
    this.#bindings = Object.freeze([...bindings]);
  }

  async inspect(certificate: Uint8Array): Promise<CertificateMetadata> {
    const binding = this.#bindings.find((item) =>
      equalBytes(item.der, certificate),
    );
    if (!binding) {
      throw new TypeError("Unknown hybrid integration-test certificate.");
    }
    return binding.metadata;
  }

  async matchesPublicKey(
    certificate: Uint8Array,
    publicKey: Uint8Array,
  ): Promise<boolean> {
    const binding = this.#bindings.find((item) =>
      equalBytes(item.der, certificate),
    );
    return binding !== undefined &&
      equalBytes(binding.metadata.publicKey, publicKey);
  }
}

function createTestCertificate(
  serial: number,
  publicKeyAlgorithmOid: string,
  publicKey: Uint8Array,
): CertificateBinding {
  const der = strictAsn1Codec.encodeDer(
    constructed(UNIVERSAL.sequence, [
      constructed(UNIVERSAL.sequence, [
        primitive(UNIVERSAL.integer, encodeInteger(serial)),
      ]),
    ]),
  );
  const metadata: CertificateMetadata = Object.freeze({
    subject: "CN=MajikPAdES Hybrid Test Signer " + serial,
    issuer: "CN=MajikPAdES Hybrid Test CA",
    serialNumber: Uint8Array.of(serial),
    notBefore: new Date("2026-01-01T00:00:00.000Z"),
    notAfter: new Date("2028-01-01T00:00:00.000Z"),
    publicKeyAlgorithm: Object.freeze({ oid: publicKeyAlgorithmOid }),
    publicKey: new Uint8Array(publicKey),
    keyUsage: Object.freeze(["digitalSignature"]),
    isCa: false,
    issuerNameDer: new Uint8Array(TEST_ISSUER_DER),
    subjectNameDer: new Uint8Array(TEST_ISSUER_DER),
  });
  return Object.freeze({ der, metadata });
}

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) {
    difference |= left[index]! ^ right[index]!;
  }
  return difference === 0;
}

describe("Majik Key PKCS#10 certificate requests", () => {
  it("creates verifiable DER requests for Ed25519 and ML-DSA-65 without exporting private keys", async () => {
    const account = await MajikKey.create(
      TEST_MNEMONIC,
      TEST_PASSPHRASE,
      "pades-pkcs10-test",
      { keys: [KeyId.ML_DSA_65] },
    );
    const subject = {
      commonName: "PAdES Test Signer",
      organizationName: "Majikah Solutions",
      countryName: "PH",
      emailAddress: "pades@example.invalid",
    };

    try {
      for (const [keyId, expectedOid] of [
        [KeyId.ED25519, "1.3.101.112"],
        [KeyId.ML_DSA_65, "2.16.840.1.101.3.4.3.18"],
      ] as const) {
        const request = await createPAdESCertificateSigningRequest(account, {
          keyId,
          subject,
        });
        expect(request.der).toBeInstanceOf(Uint8Array);
        expect(request.fileName).toMatch(/\.csr\.der$/);
        expect(request.pem).toContain("-----BEGIN CERTIFICATE REQUEST-----");
        expect(request.signatureAlgorithm.oid).toBe(expectedOid);

        const requestValue = strictAsn1Codec.decodeDer(
          request.der,
          DEFAULT_ASN1_LIMITS,
        );
        const requestFields = expectConstructed(
          requestValue,
          0,
          UNIVERSAL.sequence,
          "PKCS#10 CertificationRequest",
        );
        expect(requestFields).toHaveLength(3);
        const requestInfoFields = expectConstructed(
          requestFields[0]!,
          0,
          UNIVERSAL.sequence,
          "PKCS#10 CertificationRequestInfo",
        );
        expect(requestInfoFields).toHaveLength(4);
        const spkiFields = expectConstructed(
          requestInfoFields[2]!,
          0,
          UNIVERSAL.sequence,
          "PKCS#10 SubjectPublicKeyInfo",
        );
        const spkiAlgorithmFields = expectConstructed(
          spkiFields[0]!,
          0,
          UNIVERSAL.sequence,
          "PKCS#10 SubjectPublicKeyInfo AlgorithmIdentifier",
        );
        expect(
          decodeObjectIdentifier(
            expectPrimitive(
              spkiAlgorithmFields[0]!,
              0,
              UNIVERSAL.objectIdentifier,
              "PKCS#10 SubjectPublicKeyInfo algorithm OID",
            ),
          ),
        ).toBe(expectedOid);

        const signatureAlgorithmFields = expectConstructed(
          requestFields[1]!,
          0,
          UNIVERSAL.sequence,
          "PKCS#10 signature AlgorithmIdentifier",
        );
        expect(
          decodeObjectIdentifier(
            expectPrimitive(
              signatureAlgorithmFields[0]!,
              0,
              UNIVERSAL.objectIdentifier,
              "PKCS#10 signature algorithm OID",
            ),
          ),
        ).toBe(expectedOid);
        const signatureBits = expectPrimitive(
          requestFields[2]!,
          0,
          UNIVERSAL.bitString,
          "PKCS#10 signature BIT STRING",
        );
        expect(signatureBits[0]).toBe(0);

        const provider = new MajikSignatureAdapter(
          new MajikKeyAdapter(account),
          ALGORITHM_IDENTIFIER_REGISTRY,
        ).require(keyId);
        expect(
          await provider.verify(
            strictAsn1Codec.encodeDer(requestFields[0]!),
            signatureBits.subarray(1),
            account.getPublicKey(keyId),
          ),
        ).toBe(true);

        // PKCS#9 extensionRequest asks the CA for a signing KeyUsage.
        const attributes = expectConstructed(
          requestInfoFields[3]!,
          2,
          0,
          "PKCS#10 attributes [0]",
        );
        expect(attributes).toHaveLength(1);
      }
    } finally {
      account.lock();
    }
  });

  it("requires the account to remain unlocked while generating a request", async () => {
    const account = await MajikKey.create(
      TEST_MNEMONIC,
      TEST_PASSPHRASE,
      "pades-pkcs10-locked-test",
      { keys: [] },
    );
    account.lock();
    await expect(
      createPAdESCertificateSigningRequest(account, {
        keyId: KeyId.ED25519,
        subject: { commonName: "Locked Account" },
      }),
    ).rejects.toThrow(/locked/i);
  });
});

describe("MajikPAdESV1 account-first API", () => {
  it("accepts a Blob and a direct unlocked MajikKey account for signing", async () => {
    const account = await MajikKey.create(
      TEST_MNEMONIC,
      TEST_PASSPHRASE,
      "pades-filelike-account-signing",
      { keys: [KeyId.ED25519] },
    );
    const backend = new MultiRevisionMemoryPdfBackend();
    const certificate = createTestCertificate(
      9,
      "1.3.101.112",
      account.getPublicKey(KeyId.ED25519),
    );
    const certificateProvider = new HybridTestCertificateProvider([certificate]);
    const handler = new MajikPAdESV1({
      pdfBackend: backend,
      certificateProvider,
      now: () => new Date(TEST_NOW.getTime()),
    });
    const pdfFile = new Blob([PDF_HEADER.buffer as ArrayBuffer]);

    try {
      expect(account.isLocked).toBe(false);
      const signed = await handler.sign(pdfFile, account, {
        profile: "B-B",
        certificate: certificate.der,
        field: {
          name: "Signature-Account-First",
          page: 0,
          rect: [0, 0, 180, 48],
        },
      });
      expect(signed.signatureAlgorithm.oid).toBe("1.3.101.112");
      expect(signed.signatureFieldName).toBe("Signature-Account-First");
      expect(signed.document).toBeInstanceOf(Uint8Array);
      expect((await backend.inspect(signed.document)).signatures).toHaveLength(1);
    } finally {
      account.lock();
    }
  });

  it("rejects a locked account before normalizing the file or inspecting certificates", async () => {
    const account = await MajikKey.create(
      TEST_MNEMONIC,
      TEST_PASSPHRASE,
      "pades-locked-normal-account",
      { keys: [KeyId.ED25519] },
    );
    const certificateProvider = {
      inspect: vi.fn<CertificateProvider["inspect"]>(),
      matchesPublicKey: vi.fn<CertificateProvider["matchesPublicKey"]>(),
    } as unknown as CertificateProvider;
    const pdfBackend = {
      inspect: vi.fn<PdfBackend["inspect"]>(),
      prepareIncrementalSignature: vi.fn<PdfBackend["prepareIncrementalSignature"]>(),
      embedSignature: vi.fn<PdfBackend["embedSignature"]>(),
    } as unknown as PdfBackend;
    const handler = new MajikPAdESV1({ pdfBackend, certificateProvider });
    account.lock();

    await expect(
      handler.sign(
        {} as Blob,
        account,
        {
          profile: "B-B",
          certificate: new Uint8Array([0x30]),
          field: {
            name: "Signature-Locked",
            page: 0,
            rect: [0, 0, 100, 40],
          },
        },
      ),
    ).rejects.toThrow(/locked/i);
    expect(certificateProvider.inspect).not.toHaveBeenCalled();
    expect(pdfBackend.inspect).not.toHaveBeenCalled();
  });
});

describe("MajikPAdESV1.signerFromKey", () => {
  it("binds two issued certificates to one account and signs through the reusable signer handle", async () => {
    const account = await MajikKey.create(
      TEST_MNEMONIC,
      TEST_PASSPHRASE,
      "pades-hybrid-signer-factory",
      { keys: [KeyId.ML_DSA_65] },
    );
    const ed25519Certificate = createTestCertificate(
      31,
      "1.3.101.112",
      account.getPublicKey(KeyId.ED25519),
    );
    const mlDsa65Certificate = createTestCertificate(
      32,
      "2.16.840.1.101.3.4.3.18",
      account.getPublicKey(KeyId.ML_DSA_65),
    );
    const certificateProvider = new HybridTestCertificateProvider([
      ed25519Certificate,
      mlDsa65Certificate,
    ]);
    const backend = new MultiRevisionMemoryPdfBackend();
    const handler = new MajikPAdESV1({
      pdfBackend: backend,
      certificateProvider,
      now: () => new Date(TEST_NOW.getTime()),
    });

    try {
      const signer = await handler.signerFromKey(account, {
        certificates: {
          ed25519: ed25519Certificate.der,
          mlDsa65: mlDsa65Certificate.der,
        },
      });
      expect(Object.isFrozen(signer)).toBe(true);
      expect(signer.ed25519.keyReference.keyId).toBe(KeyId.ED25519);
      expect(signer.mlDsa65.keyReference.keyId).toBe(KeyId.ML_DSA_65);

      const result = await handler.signHybrid(
        PDF_HEADER,
        signer,
        {
          ed25519: {
            profile: "B-B",
            field: {
              name: "Signer-Ed25519",
              page: 0,
              rect: [0, 0, 180, 48],
            },
          },
          mlDsa65: {
            profile: "B-B",
            field: {
              name: "Signer-MLDSA65",
              page: 0,
              rect: [0, 52, 180, 100],
            },
          },
        },
      );
      expect(result.signatures.ed25519.signatureAlgorithm.oid).toBe("1.3.101.112");
      expect(result.signatures.mlDsa65.signatureAlgorithm.oid).toBe("2.16.840.1.101.3.4.3.18");

      account.lock();
      await expect(
        handler.signHybrid(
          {} as Blob,
          signer,
          {
            ed25519: {
              profile: "B-B",
              field: {
                name: "Signer-Ed25519-Locked",
                page: 0,
                rect: [0, 0, 180, 48],
              },
            },
            mlDsa65: {
              profile: "B-B",
              field: {
                name: "Signer-MLDSA65-Locked",
                page: 0,
                rect: [0, 52, 180, 100],
              },
            },
          },
        ),
      ).rejects.toThrow(/locked/i);
    } finally {
      account.lock();
    }
  });

  it("rejects certificates that do not belong to the supplied MajikKey account", async () => {
    const account = await MajikKey.create(
      TEST_MNEMONIC,
      TEST_PASSPHRASE,
      "pades-hybrid-signer-mismatch",
      { keys: [KeyId.ML_DSA_65] },
    );
    const other = await MajikKey.create(
      OTHER_TEST_MNEMONIC,
      TEST_PASSPHRASE,
      "pades-hybrid-signer-mismatch-other",
      { keys: [KeyId.ML_DSA_65] },
    );
    expect(
      equalBytes(
        account.getPublicKey(KeyId.ED25519),
        other.getPublicKey(KeyId.ED25519),
      ),
    ).toBe(false);
    const ed25519Certificate = createTestCertificate(
      41,
      "1.3.101.112",
      other.getPublicKey(KeyId.ED25519),
    );
    const mlDsa65Certificate = createTestCertificate(
      42,
      "2.16.840.1.101.3.4.3.18",
      account.getPublicKey(KeyId.ML_DSA_65),
    );
    const certificateProvider = new HybridTestCertificateProvider([
      ed25519Certificate,
      mlDsa65Certificate,
    ]);
    const handler = new MajikPAdESV1({ certificateProvider });

    await expect(
      handler.signerFromKey(account, {
        certificates: {
          ed25519: ed25519Certificate.der,
          mlDsa65: mlDsa65Certificate.der,
        },
      }),
    ).rejects.toThrow(/Ed25519 signer certificate/);
    account.lock();
    other.lock();
  });
});

describe("PAdESHybridSigningService", () => {
  it("signs and verifies both standalone algorithms in successive PDF revisions", async () => {
    const account = await MajikKey.create(
      TEST_MNEMONIC,
      TEST_PASSPHRASE,
      "pades-hybrid-integration",
      { keys: [KeyId.ML_DSA_65] },
    );
    const backend = new MultiRevisionMemoryPdfBackend();
    const ed25519Certificate = createTestCertificate(
      1,
      "1.3.101.112",
      account.getPublicKey(KeyId.ED25519),
    );
    const mlDsa65Certificate = createTestCertificate(
      2,
      "2.16.840.1.101.3.4.3.18",
      account.getPublicKey(KeyId.ML_DSA_65),
    );
    const certificateProvider = new HybridTestCertificateProvider([
      ed25519Certificate,
      mlDsa65Certificate,
    ]);
    const service = new PAdESHybridSigningService(
      backend,
      certificateProvider,
      { now: () => new Date(TEST_NOW.getTime()) },
    );

    try {
      expect(account.hasKeys([KeyId.ED25519, KeyId.ML_DSA_65])).toBe(true);
      expect(account.isLocked).toBe(false);

      const signed = await service.sign(
        new Uint8Array(PDF_HEADER),
        account,
        {
          certificates: {
            ed25519: ed25519Certificate.der,
            mlDsa65: mlDsa65Certificate.der,
          },
          ed25519: {
            profile: "B-B",
            field: {
              name: "Signature-Ed25519",
              page: 0,
              rect: [0, 0, 180, 48],
            },
          },
          mlDsa65: {
            profile: "B-B",
            field: {
              name: "Signature-MLDSA65",
              page: 0,
              rect: [0, 60, 180, 108],
            },
          },
        },
      );

      expect(signed.profile).toBe("PADES_ED25519_MLDSA65");
      expect(signed.requiredKeyIds).toEqual([
        KeyId.ED25519,
        KeyId.ML_DSA_65,
      ]);
      expect(signed.signatures.ed25519.signatureAlgorithm.oid).toBe(
        "1.3.101.112",
      );
      expect(signed.signatures.mlDsa65.signatureAlgorithm.oid).toBe(
        "2.16.840.1.101.3.4.3.18",
      );
      expect(signed.signatures.ed25519.revision).toBe(2);
      expect(signed.signatures.mlDsa65.revision).toBe(3);

      const snapshot = await backend.inspect(signed.document);
      expect(snapshot.revisionCount).toBe(3);
      expect(snapshot.signatures).toHaveLength(2);
      expect(snapshot.signatures.map((item) => item.fieldName)).toEqual([
        "Signature-Ed25519",
        "Signature-MLDSA65",
      ]);
      expect(snapshot.signatures.map((item) => item.signerInfoCount)).toEqual([
        1,
        1,
      ]);
      expect(snapshot.signatures.map((item) => item.revision)).toEqual([2, 3]);

      const report = await service.verify(signed.document, {
        ed25519FieldName: "Signature-Ed25519",
        mlDsa65FieldName: "Signature-MLDSA65",
      });

      expect(report.ed25519.pdfIntegrity).toBe("valid");
      expect(report.ed25519.cryptographicSignature).toBe("valid");
      expect(report.ed25519.profileConformance).toBe("valid");
      expect(report.mlDsa65.pdfIntegrity).toBe("valid");
      expect(report.mlDsa65.cryptographicSignature).toBe("valid");
      expect(report.mlDsa65.profileConformance).toBe("valid");
      expect(report.overall).toBe("valid");
    } finally {
      account.lock();
    }
  });

  it("rejects an account missing ML-DSA-65 before certificate or PDF operations", async () => {
    const pdf = {
      inspect: vi.fn<PdfBackend["inspect"]>(),
      prepareIncrementalSignature: vi.fn<PdfBackend["prepareIncrementalSignature"]>(),
      embedSignature: vi.fn<PdfBackend["embedSignature"]>(),
    } as unknown as PdfBackend;
    const certificates = {
      inspect: vi.fn<CertificateProvider["inspect"]>(),
      matchesPublicKey: vi.fn<CertificateProvider["matchesPublicKey"]>(),
    } as unknown as CertificateProvider;
    const account = await MajikKey.create(
      TEST_MNEMONIC,
      TEST_PASSPHRASE,
      "pades-missing-hybrid-slot",
      { keys: [KeyId.ED25519] },
    );
    const service = new PAdESHybridSigningService(pdf, certificates);
    const options = {
      certificates: {
        ed25519: Uint8Array.of(0x30, 0x00),
        mlDsa65: Uint8Array.of(0x30, 0x00),
      },
      ed25519: {
        profile: "B-B" as const,
        field: {
          name: "Signer-Ed25519",
          page: 0,
          rect: [0, 0, 100, 40] as const,
        },
      },
      mlDsa65: {
        profile: "B-B" as const,
        field: {
          name: "Signer-MLDSA65",
          page: 0,
          rect: [0, 50, 100, 90] as const,
        },
      },
    };

    try {
      expect(account.isLocked).toBe(false);
      expect(account.hasKey(KeyId.ML_DSA_65)).toBe(false);
      await expect(
        service.sign(
          Uint8Array.of(0x25, 0x50, 0x44, 0x46),
          account,
          options,
        ),
      ).rejects.toThrow(KeyId.ML_DSA_65);

      expect(certificates.inspect).not.toHaveBeenCalled();
      expect(certificates.matchesPublicKey).not.toHaveBeenCalled();
      expect(pdf.prepareIncrementalSignature).not.toHaveBeenCalled();
      expect(pdf.embedSignature).not.toHaveBeenCalled();
    } finally {
      account.lock();
    }
  });

  it("rejects an otherwise complete account while locked before certificate or PDF work", async () => {
    const pdf = {
      inspect: vi.fn<PdfBackend["inspect"]>(),
      prepareIncrementalSignature: vi.fn<PdfBackend["prepareIncrementalSignature"]>(),
      embedSignature: vi.fn<PdfBackend["embedSignature"]>(),
    } as unknown as PdfBackend;
    const certificates = {
      inspect: vi.fn<CertificateProvider["inspect"]>(),
      matchesPublicKey: vi.fn<CertificateProvider["matchesPublicKey"]>(),
    } as unknown as CertificateProvider;
    const account = await MajikKey.create(
      TEST_MNEMONIC,
      TEST_PASSPHRASE,
      "pades-locked-hybrid-account",
      { keys: [KeyId.ML_DSA_65] },
    );
    account.lock();
    const service = new PAdESHybridSigningService(pdf, certificates);
    const options = {
      certificates: {
        ed25519: Uint8Array.of(0x30, 0x00),
        mlDsa65: Uint8Array.of(0x30, 0x00),
      },
      ed25519: {
        profile: "B-B" as const,
        field: {
          name: "Signature-Ed25519",
          page: 0,
          rect: [0, 0, 100, 40] as const,
        },
      },
      mlDsa65: {
        profile: "B-B" as const,
        field: {
          name: "Signature-MLDSA65",
          page: 0,
          rect: [0, 50, 100, 90] as const,
        },
      },
    };

    await expect(
      service.sign(
        Uint8Array.of(0x25, 0x50, 0x44, 0x46),
        account,
        options,
      ),
    ).rejects.toThrow(/locked/i);

    expect(certificates.inspect).not.toHaveBeenCalled();
    expect(pdf.prepareIncrementalSignature).not.toHaveBeenCalled();
    expect(pdf.embedSignature).not.toHaveBeenCalled();
  });
});
