import { describe, expect, it, vi } from "vitest";
import { KeyId, type MajikKey } from "@majikah/majik-key";
import type { CertificateProvider } from "../../../src/core/certificate/certificate-provider.js";
import type { PdfBackend } from "../../../src/core/pdf/pdf-backend.js";
import { PAdESHybridSigningService } from "../../../src/core/pades/hybrid-signing-service.js";

describe("PAdESHybridSigningService key preflight", () => {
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
    const account = {
      fingerprint: "hybrid-test-account",
      isLocked: false,
      hasKey: (keyId: KeyId) => keyId === KeyId.ED25519,
      getPublicKey: vi.fn<MajikKey["getPublicKey"]>(),
      getPrivateKey: vi.fn<MajikKey["getPrivateKey"]>(),
    } as unknown as MajikKey;
    const service = new PAdESHybridSigningService(pdf, certificates);
    const field = { page: 0, rect: [0, 0, 0, 0] as const };
    const signer = {
      account,
      certificates: {
        ed25519: Uint8Array.of(0x30, 0x00),
        mlDsa65: Uint8Array.of(0x30, 0x00),
      },
    };
    const options = {
      ed25519: { profile: "B-B" as const, field: { ...field, name: "Signer-Ed25519" } },
      mlDsa65: { profile: "B-B" as const, field: { ...field, name: "Signer-MLDSA65" } },
    };

    await expect(
      service.sign(Uint8Array.of(0x25, 0x50, 0x44, 0x46), signer, options),
    ).rejects.toThrow(KeyId.ML_DSA_65);

    expect(certificates.inspect).not.toHaveBeenCalled();
    expect(certificates.matchesPublicKey).not.toHaveBeenCalled();
    expect(pdf.prepareIncrementalSignature).not.toHaveBeenCalled();
    expect(pdf.embedSignature).not.toHaveBeenCalled();
    expect(account.getPrivateKey).not.toHaveBeenCalled();
  });
});
