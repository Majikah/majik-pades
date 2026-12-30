import { readFile } from "node:fs/promises";
import { beforeAll, describe, expect, it } from "vitest";
import {
  MajikX509CertificateProvider,
  NodeX509CertificateProvider,
} from "../../../src/adapters/majik-x509/certificate-provider.js";

let certificate: Uint8Array;

beforeAll(async () => {
  certificate = new Uint8Array(
    await readFile(
      new URL("../../fixtures/certificates/ed25519-signer.der", import.meta.url),
    ),
  );
});

describe("MajikX509CertificateProvider", () => {
  it("projects strict MajikX509 DER certificate metadata and extensions", async () => {
    const provider = new MajikX509CertificateProvider();
    const metadata = await provider.inspect(certificate);

    expect(metadata.subject).toContain("MajikPAdES Test Signer");
    expect(metadata.publicKeyAlgorithm.oid).toBe("1.3.101.112");
    expect(metadata.publicKey).toHaveLength(32);
    expect(metadata.keyUsage).toContain("digitalSignature");
    expect(metadata.isCa).toBe(false);
    expect(metadata.serialNumber.length).toBeGreaterThan(0);
    expect(metadata.issuerNameDer).toBeInstanceOf(Uint8Array);
    expect(metadata.subjectNameDer).toBeInstanceOf(Uint8Array);
    expect(metadata.subjectKeyIdentifier).toBeInstanceOf(Uint8Array);
  });

  it("preserves the KeyUsage bits present in the DER fixture", async () => {
    const metadata = await new MajikX509CertificateProvider().inspect(certificate);

    // This fixture carries digitalSignature only. The E2E CA-issued signer
    // certificates separately cover nonRepudiation -> contentCommitment mapping.
    expect(metadata.keyUsage).toEqual(["digitalSignature"]);
  });

  it("matches only the exact certificate subject public-key bytes", async () => {
    const provider = new MajikX509CertificateProvider();
    const metadata = await provider.inspect(certificate);
    await expect(
      provider.matchesPublicKey(certificate, metadata.publicKey),
    ).resolves.toBe(true);

    const wrongKey = new Uint8Array(metadata.publicKey);
    wrongKey[0] = wrongKey[0]! ^ 0x01;
    await expect(
      provider.matchesPublicKey(certificate, wrongKey),
    ).resolves.toBe(false);
  });

  it("rejects malformed and oversized certificate input", async () => {
    const provider = new MajikX509CertificateProvider();
    await expect(provider.inspect(Uint8Array.of(0x30, 0x00))).rejects.toThrow();
    await expect(
      provider.inspect(new Uint8Array(1024 * 1024 + 1)),
    ).rejects.toThrow(/limit/i);
  });

  it("retains the old provider name as a deprecated adapter alias", () => {
    expect(new NodeX509CertificateProvider()).toBeInstanceOf(
      MajikX509CertificateProvider,
    );
  });

  it("exposes the upstream MajikX509 certificate model without a second parser", () => {
    const parsed = new MajikX509CertificateProvider().parseCertificate(certificate);
    expect(parsed.der).toEqual(certificate);
    expect(parsed.subjectPublicKeyInfo.subjectPublicKey).toHaveLength(32);
    expect(parsed.tbsCertificateDer).toBeInstanceOf(Uint8Array);
  });
});
