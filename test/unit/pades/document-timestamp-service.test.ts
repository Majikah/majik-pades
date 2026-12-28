import { describe, expect, it } from "vitest";
import type { CertificateProvider } from "../../../src/core/certificate/certificate-provider.js";
import type { TrustProvider } from "../../../src/core/certificate/trust-provider.js";
import type { SignatureProvider } from "../../../src/core/crypto/signer-provider.js";
import type { PdfBackend } from "../../../src/core/pdf/pdf-backend.js";
import type {
  PdfDocumentSnapshot,
  PdfSignatureFieldOptions,
  PreparedPdfSignature,
} from "../../../src/core/pdf/types.js";
import { PAdESDocumentTimeStampService } from "../../../src/core/pades/document-timestamp-service.js";

const provider: SignatureProvider = Object.freeze({
  id: "test-tsa-provider",
  algorithm: Object.freeze({ oid: "1.3.101.112" }),
  async sign(): Promise<Uint8Array> {
    return Uint8Array.of(1);
  },
  async verify(): Promise<boolean> {
    return true;
  },
});

const trustProvider: TrustProvider = Object.freeze({
  async validate() {
    return Object.freeze({
      status: "valid" as const,
      chain: Object.freeze([Uint8Array.of(1)]),
      diagnostics: Object.freeze([]),
      revocationStatus: "not-evaluated" as const,
    });
  },
});

const certificateProvider: CertificateProvider = Object.freeze({
  async inspect() {
    throw new Error("Not used when the PDF contains no document timestamps.");
  },
  async matchesPublicKey() {
    return false;
  },
});

const snapshot: PdfDocumentSnapshot = Object.freeze({
  pdfVersion: "2.0",
  byteLength: 10,
  revisionCount: 1,
  encrypted: false,
  signatures: Object.freeze([]),
  documentTimeStamps: Object.freeze([]),
  fields: Object.freeze([]),
});

const backend: PdfBackend = Object.freeze({
  async inspect(document: Uint8Array): Promise<PdfDocumentSnapshot> {
    return Object.freeze({
      ...snapshot,
      byteLength: document.length,
    });
  },
  async prepareIncrementalSignature(
    _document: Uint8Array,
    _field: PdfSignatureFieldOptions,
    _contentsCapacity: number,
  ): Promise<PreparedPdfSignature> {
    throw new Error("Not used by this test.");
  },
  async embedSignature(
    _prepared: PreparedPdfSignature,
    _cmsSignedData: Uint8Array,
  ): Promise<Uint8Array> {
    throw new Error("Not used by this test.");
  },
});

const verifyOptions = Object.freeze({
  signatureProviders: Object.freeze([provider]),
  trustProvider,
  trustAnchors: Object.freeze([Uint8Array.of(1)]),
});

describe("PAdES document timestamp service", () => {
  it("returns an empty validation set when a PDF has no document timestamps", async () => {
    const service = new PAdESDocumentTimeStampService(backend, certificateProvider);
    await expect(service.verify(Uint8Array.of(1), verifyOptions)).resolves.toEqual([]);
  });

  it("fails closed when the PDF backend cannot prepare /DocTimeStamp revisions", async () => {
    const service = new PAdESDocumentTimeStampService(backend, certificateProvider);
    await expect(service.create(Uint8Array.of(1), {
      ...verifyOptions,
      tsaProvider: {
        async timestamp() {
          return Uint8Array.of(1);
        },
      },
      timeoutMs: 1_000,
    })).rejects.toThrow(/does not support incremental \/DocTimeStamp creation/);
  });
});
