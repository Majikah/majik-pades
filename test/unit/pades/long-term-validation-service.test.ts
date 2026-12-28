import { describe, expect, it } from "vitest";
import type {
  CertificateProvider,
} from "../../../src/core/certificate/certificate-provider.js";
import type {
  CertificateMetadata,
} from "../../../src/core/certificate/types.js";
import type {
  PAdESValidationMaterial,
  PAdESValidationMaterialProvider,
  PAdESValidationMaterialRequest,
} from "../../../src/core/certificate/validation-material-provider.js";
import type {
  TrustProvider,
  TrustValidationInput,
  TrustValidationResult,
} from "../../../src/core/certificate/trust-provider.js";
import type {
  SignatureProvider,
} from "../../../src/core/crypto/signer-provider.js";
import type {
  SigningKeyReference,
} from "../../../src/core/crypto/key-provider.js";
import type { PdfBackend } from "../../../src/core/pdf/pdf-backend.js";
import type {
  PdfDocumentSnapshot,
  PdfSignatureFieldOptions,
  PreparedPdfSignature,
} from "../../../src/core/pdf/types.js";
import {
  PAdESLongTermValidationService,
  type PAdESLongTermValidationOptions,
} from "../../../src/core/pades/long-term-validation-service.js";

const certificateMetadata: CertificateMetadata = Object.freeze({
  subject: "CN=B-LT Test",
  issuer: "CN=B-LT Test CA",
  serialNumber: Uint8Array.of(1),
  notBefore: new Date("2026-01-01T00:00:00.000Z"),
  notAfter: new Date("2028-01-01T00:00:00.000Z"),
  publicKeyAlgorithm: Object.freeze({ oid: "1.3.101.112" }),
  publicKey: Uint8Array.of(1),
  keyUsage: Object.freeze(["digitalSignature"]),
  isCa: false,
  issuerNameDer: Uint8Array.of(1),
  subjectNameDer: Uint8Array.of(1),
  extendedKeyUsage: Object.freeze([]),
  extendedKeyUsageCritical: false,
});

const certificateProvider: CertificateProvider = Object.freeze({
  async inspect(_certificate: Uint8Array): Promise<CertificateMetadata> {
    return certificateMetadata;
  },
  async matchesPublicKey(_certificate: Uint8Array, _publicKey: Uint8Array): Promise<boolean> {
    return true;
  },
});

const signatureProvider: SignatureProvider = Object.freeze({
  id: "test-signature-provider",
  algorithm: Object.freeze({ oid: "1.3.101.112" }),
  async sign(_message: Uint8Array, _reference: SigningKeyReference): Promise<Uint8Array> {
    return Uint8Array.of(1);
  },
  async verify(
    _message: Uint8Array,
    _signature: Uint8Array,
    _publicKey: Uint8Array,
  ): Promise<boolean> {
    return true;
  },
});

const trustProvider: TrustProvider = Object.freeze({
  async validate(_input: TrustValidationInput): Promise<TrustValidationResult> {
    return Object.freeze({
      status: "indeterminate",
      chain: Object.freeze([]),
      diagnostics: Object.freeze([]),
      revocationStatus: "not-evaluated",
    });
  },
});

const materialProvider: PAdESValidationMaterialProvider = Object.freeze({
  async acquire(_input: PAdESValidationMaterialRequest): Promise<PAdESValidationMaterial> {
    return Object.freeze({
      certificates: Object.freeze([]),
      ocspResponses: Object.freeze([]),
      crls: Object.freeze([]),
    });
  },
});

const options: PAdESLongTermValidationOptions = Object.freeze({
  signatureProviders: Object.freeze([signatureProvider]),
  timestampSignatureProviders: Object.freeze([signatureProvider]),
  trustProvider,
  trustAnchors: Object.freeze([Uint8Array.of(1)]),
  timestampTrustProvider: trustProvider,
  timestampTrustAnchors: Object.freeze([Uint8Array.of(1)]),
  validationMaterialProvider: materialProvider,
});

const emptySnapshot: PdfDocumentSnapshot = Object.freeze({
  pdfVersion: "1.7",
  byteLength: 0,
  revisionCount: 1,
  encrypted: false,
  signatures: Object.freeze([]),
  fields: Object.freeze([]),
});

const backendWithoutDss: PdfBackend = Object.freeze({
  async inspect(_document: Uint8Array): Promise<PdfDocumentSnapshot> {
    return emptySnapshot;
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

const baseline = Object.freeze({
  async verify(): Promise<readonly []> {
    return Object.freeze([]);
  },
});

describe("PAdES long-term validation service", () => {
  it("fails closed when the PDF backend cannot append and read DSS data", async () => {
    const service = new PAdESLongTermValidationService(
      backendWithoutDss,
      certificateProvider,
      baseline,
    );
    await expect(service.augment(Uint8Array.of(1), options))
      .rejects.toThrow(/does not support incremental DSS/);
  });

  it("fails closed when the PDF backend cannot read DSS data for verification", async () => {
    const service = new PAdESLongTermValidationService(
      backendWithoutDss,
      certificateProvider,
      baseline,
    );
    await expect(service.verify(Uint8Array.of(1), options))
      .rejects.toThrow(/does not support DSS inspection/);
  });
});
