import {
  createPublicKey,
  generateKeyPairSync,
  sign as nodeSign,
  verify as nodeVerify,
} from "node:crypto";
import { describe, expect, it } from "vitest";
import type { CertificateProvider } from "../../../src/core/certificate/certificate-provider.js";
import type { CertificateMetadata } from "../../../src/core/certificate/types.js";
import type { KeyProvider, SigningKeyReference } from "../../../src/core/crypto/key-provider.js";
import type { SignatureProvider } from "../../../src/core/crypto/signer-provider.js";
import { embedPdfContents, createPdfByteRange } from "../../../src/core/pdf/byte-range.js";
import type { PdfBackend } from "../../../src/core/pdf/pdf-backend.js";
import type {
  PdfDocumentSnapshot,
  PdfSignatureFieldOptions,
  PreparedPdfSignature,
} from "../../../src/core/pdf/types.js";
import { PAdESBaselineService } from "../../../src/core/pades/baseline-bb-service.js";
import { strictAsn1Codec } from "../../../src/core/asn1/strict-codec.js";
import { constructed, UNIVERSAL } from "../../../src/core/cms/asn1-helpers.js";
import { KeyId } from "@majikah/majik-key";
import type { PAdESSigner, PAdESSignOptions } from "../../../src/protocol/v1/types.js";

const keyPair = generateKeyPairSync("ed25519");
const PUBLIC_KEY = new Uint8Array(keyPair.publicKey.export({ format: "der", type: "spki" }).subarray(-32));
const PUBLIC_KEY_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const publicKeyObject = createPublicKey({
  key: Buffer.concat([PUBLIC_KEY_SPKI_PREFIX, Buffer.from(PUBLIC_KEY)]),
  format: "der",
  type: "spki",
});
const CERTIFICATE = strictAsn1Codec.encodeDer(
  constructed(UNIVERSAL.sequence, [constructed(UNIVERSAL.sequence, [])]),
);
const ISSUER_DER = strictAsn1Codec.encodeDer(constructed(UNIVERSAL.sequence, []));

class MemoryPdfBackend implements PdfBackend {
  #prepared: PreparedPdfSignature | undefined;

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
    const hex = new TextDecoder().decode(document.subarray(tokenStart + 1, tokenEnd - 1));
    const contents = new Uint8Array(prepared.contentsCapacity);
    for (let index = 0; index < contents.length; index += 1) {
      contents[index] = Number.parseInt(hex.slice(index * 2, index * 2 + 2), 16);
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
      issuerNameDer: new Uint8Array(ISSUER_DER),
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
  async sign(message: Uint8Array): Promise<Uint8Array> {
    return new Uint8Array(nodeSign(null, Buffer.from(message), keyPair.privateKey));
  },
  async verify(
    message: Uint8Array,
    signature: Uint8Array,
    publicKey: Uint8Array,
  ): Promise<boolean> {
    if (!equalBytes(publicKey, PUBLIC_KEY)) return false;
    return nodeVerify(null, Buffer.from(message), publicKeyObject, Buffer.from(signature));
  },
});

const signer: PAdESSigner = Object.freeze({
  certificate: CERTIFICATE,
  provider: signatureProvider,
  keyReference,
  keyProvider,
});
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
    const service = new PAdESBaselineService(backend, new MemoryCertificateProvider(), {
      now: () => new Date("2026-12-28T00:00:00.000Z"),
    });
    const signed = await service.sign(new TextEncoder().encode("%PDF-1.7\n"), signer, signOptions);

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

  it("detects changes to bytes covered by the PDF ByteRange", async () => {
    const backend = new MemoryPdfBackend();
    const service = new PAdESBaselineService(backend, new MemoryCertificateProvider(), {
      now: () => new Date("2026-12-28T00:00:00.000Z"),
    });
    const signed = await service.sign(new TextEncoder().encode("%PDF-1.7\n"), signer, signOptions);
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
    const service = new PAdESBaselineService(backend, new MemoryCertificateProvider(false), {
      now: () => new Date("2026-12-28T00:00:00.000Z"),
    });
    await expect(service.sign(
      new TextEncoder().encode("%PDF-1.7\n"),
      signer,
      signOptions,
    )).rejects.toThrow(/does not match/);
  });

  it("rejects B-T and later profiles until their own phases are implemented", async () => {
    const service = new PAdESBaselineService(new MemoryPdfBackend(), new MemoryCertificateProvider(), {
      now: () => new Date("2026-12-28T00:00:00.000Z"),
    });
    await expect(service.sign(
      new TextEncoder().encode("%PDF-1.7\n"),
      signer,
      { ...signOptions, profile: "B-T" },
    )).rejects.toThrow(/not implemented/);
  });
});
