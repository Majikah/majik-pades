import { describe, expect, it } from "vitest";
import { MajikKey, KeyId } from "@majikah/majik-key";
import { MajikKeySignatureAdapter } from "@majikah/majik-signature";
import {
  constructed,
  encodeInteger,
  primitive,
  UNIVERSAL,
} from "../../../src/core/cms/asn1-helpers.js";
import { countCmsSignerInfos } from "../../../src/core/cms/index.js";
import { strictAsn1Codec } from "../../../src/core/asn1/strict-codec.js";
import { createPdfByteRange, embedPdfContents } from "../../../src/core/pdf/byte-range.js";
import type { PdfBackend } from "../../../src/core/pdf/pdf-backend.js";
import type {
  PdfDocumentSnapshot,
  PdfSignatureFieldOptions,
  PdfSignatureSnapshot,
  PreparedPdfSignature,
} from "../../../src/core/pdf/types.js";
import type { CertificateProvider } from "../../../src/core/certificate/certificate-provider.js";
import type { CertificateMetadata } from "../../../src/core/certificate/types.js";
import { createMajikPAdESAdapters } from "../../../src/adapters/majik-signature/pades-adapter.js";
import { MajikPAdESV1 } from "../../../src/protocol/v1/handler.js";

const TEST_MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const TEST_PASSPHRASE = "PAdES-Composite-Integration-Test-2026!";
const TEST_NOW = new Date("2026-12-29T00:00:00.000Z");
const COMPOSITE_KEY_ID = KeyId.COMPOSITE_ML_DSA_65_ECDSA_P256;
const COMPOSITE_OID = "1.3.6.1.5.5.7.6.45";
const SHA512_OID = "2.16.840.1.101.3.4.2.3";
const PDF_HEADER = new TextEncoder().encode("%PDF-1.7\n%%EOF\n");
const ISSUER_DER = strictAsn1Codec.encodeDer(
  constructed(UNIVERSAL.sequence, []),
);

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) {
    difference |= left[index]! ^ right[index]!;
  }
  return difference === 0;
}

interface CompositeCertificateBinding {
  readonly der: Uint8Array;
  readonly metadata: CertificateMetadata;
}

class CompositeCertificateProvider implements CertificateProvider {
  readonly #binding: CompositeCertificateBinding;

  constructor(binding: CompositeCertificateBinding) {
    this.#binding = Object.freeze(binding);
  }

  async inspect(certificate: Uint8Array): Promise<CertificateMetadata> {
    if (!equalBytes(certificate, this.#binding.der)) {
      throw new TypeError("Unexpected composite PAdES test certificate.");
    }
    return this.#binding.metadata;
  }

  async matchesPublicKey(
    certificate: Uint8Array,
    publicKey: Uint8Array,
  ): Promise<boolean> {
    return equalBytes(certificate, this.#binding.der) &&
      equalBytes(publicKey, this.#binding.metadata.publicKey);
  }
}

/**
 * Deterministic test PDF backend. This exercises real CMS/PAdES composition
 * and the live composite crypto handler, but is not a PDF-validator result.
 */
class CompositeMemoryPdfBackend implements PdfBackend {
  readonly #fields: PdfSignatureFieldOptions[] = [];
  #pending: PreparedPdfSignature | undefined;
  #signature: PdfSignatureSnapshot | undefined;

  async inspect(document: Uint8Array): Promise<PdfDocumentSnapshot> {
    return Object.freeze({
      pdfVersion: "1.7",
      byteLength: document.length,
      revisionCount: this.#signature ? 2 : 1,
      encrypted: false,
      signatures: Object.freeze(this.#signature ? [this.#signature] : []),
      fields: Object.freeze([...this.#fields]),
    });
  }

  async prepareIncrementalSignature(
    document: Uint8Array,
    field: PdfSignatureFieldOptions,
    contentsCapacity: number,
  ): Promise<PreparedPdfSignature> {
    const prefix = new TextEncoder().encode(
      "\n% MajikPAdES composite signature field: " + field.name + "\n/Contents ",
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
      revision: 2,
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
      throw new TypeError("Prepared PDF revision is not the current pending revision.");
    }
    const contentsEnd =
      prepared.contentsOffset + prepared.contentsCapacity * 2 + 2;
    const updated = embedPdfContents(
      prepared.document,
      { start: prepared.contentsOffset, end: contentsEnd },
      cmsSignedData,
    );
    const paddedContents = new Uint8Array(prepared.contentsCapacity);
    paddedContents.set(cmsSignedData);
    this.#signature = Object.freeze({
      fieldName: prepared.fieldName,
      subFilter: "ETSI.CAdES.detached",
      byteRange: prepared.byteRange,
      contents: paddedContents,
      signerInfoCount: countCmsSignerInfos(paddedContents, strictAsn1Codec),
      revision: prepared.revision,
    });
    this.#pending = undefined;
    return updated;
  }

  get signatureSnapshot(): PdfSignatureSnapshot | undefined {
    return this.#signature;
  }
}

function createCertificateBinding(publicKey: Uint8Array): CompositeCertificateBinding {
  const der = strictAsn1Codec.encodeDer(
    constructed(UNIVERSAL.sequence, [
      constructed(UNIVERSAL.sequence, [
        primitive(UNIVERSAL.integer, encodeInteger(45)),
      ]),
    ]),
  );
  const metadata: CertificateMetadata = Object.freeze({
    subject: "CN=MajikPAdES Composite Test Signer",
    issuer: "CN=MajikPAdES Composite Test CA",
    serialNumber: Uint8Array.of(45),
    notBefore: new Date("2026-01-01T00:00:00.000Z"),
    notAfter: new Date("2028-01-01T00:00:00.000Z"),
    publicKeyAlgorithm: Object.freeze({ oid: COMPOSITE_OID }),
    publicKey: new Uint8Array(publicKey),
    keyUsage: Object.freeze(["digitalSignature"]),
    isCa: false,
    issuerNameDer: new Uint8Array(ISSUER_DER),
    subjectNameDer: new Uint8Array(ISSUER_DER),
  });
  return Object.freeze({ der, metadata });
}

describe("Majik Key 1.5.0 + Majik Signature 2.4.0 composite PAdES", () => {
  it("exposes a ready-to-use pair of Majik Key and Majik Signature adapters", async () => {
    const account = await MajikKey.create(
      TEST_MNEMONIC,
      TEST_PASSPHRASE,
      "pades-composite-adapter-factory",
      { keys: [COMPOSITE_KEY_ID] },
    );
    try {
      const adapters = createMajikPAdESAdapters(account);
      expect(adapters.keyProvider).toBeInstanceOf(MajikKeySignatureAdapter);
      const reference = adapters.keyProvider.reference(COMPOSITE_KEY_ID);
      expect(reference.keyId).toBe(COMPOSITE_KEY_ID);
      expect(adapters.signatureAdapter.require(COMPOSITE_KEY_ID).algorithm).toEqual({
        oid: COMPOSITE_OID,
      });
    } finally {
      account.lock();
    }
  });

  it("creates one PAdES signature using the RFC 10073 ML-DSA-65 + ECDSA P-256 composite", async () => {
    const account = await MajikKey.create(
      TEST_MNEMONIC,
      TEST_PASSPHRASE,
      "pades-composite-single-signature",
      { keys: [COMPOSITE_KEY_ID] },
    );
    const publicKey = account.getPublicKey(COMPOSITE_KEY_ID);
    expect(publicKey).toHaveLength(2017);
    const certificate = createCertificateBinding(publicKey);
    const pdfBackend = new CompositeMemoryPdfBackend();
    const handler = new MajikPAdESV1({
      pdfBackend,
      certificateProvider: new CompositeCertificateProvider(certificate),
      now: () => new Date(TEST_NOW.getTime()),
    });

    try {
      const result = await handler.sign(PDF_HEADER, account, {
        profile: "B-B",
        keyId: COMPOSITE_KEY_ID,
        certificate: certificate.der,
        field: {
          name: "Signature-Composite-MLDSA65-ECDSA-P256",
          page: 0,
          rect: [0, 0, 200, 52],
        },
      });

      expect(result.signatureAlgorithm).toEqual({ oid: COMPOSITE_OID });
      expect(result.digestAlgorithm).toEqual({ oid: SHA512_OID });
      expect(result.signatureFieldName).toBe("Signature-Composite-MLDSA65-ECDSA-P256");
      expect(result.document).toBeInstanceOf(Uint8Array);
      expect(pdfBackend.signatureSnapshot?.signerInfoCount).toBe(1);
      expect(pdfBackend.signatureSnapshot?.subFilter).toBe("ETSI.CAdES.detached");
    } finally {
      account.lock();
    }
  });
});
