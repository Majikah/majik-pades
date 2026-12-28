import { readFile } from "node:fs/promises";
import { beforeAll, describe, expect, it } from "vitest";
import { NodeX509CertificateProvider } from "../../../src/core/certificate/x509-provider.js";

let certificate: Uint8Array;

beforeAll(async () => {
  certificate = new Uint8Array(
    await readFile(
      new URL(
        "../../fixtures/certificates/ed25519-signer.der",
        import.meta.url,
      ),
    ),
  );
});

describe("NodeX509CertificateProvider", () => {
  it("parses real DER certificate metadata and extensions", async () => {
    const provider = new NodeX509CertificateProvider();
    const metadata = await provider.inspect(certificate);

    expect(metadata.subject).toContain("MajikPAdES Test Signer");
    expect(metadata.publicKeyAlgorithm.oid).toBe("1.3.101.112");
    expect(metadata.publicKey).toHaveLength(32);
    expect(metadata.keyUsage).toContain("digitalSignature");
    expect(metadata.isCa).toBe(false);
    expect(metadata.serialNumber.length).toBeGreaterThan(0);
    expect(metadata.issuerNameDer).toBeInstanceOf(Uint8Array);
    expect(metadata.subjectKeyIdentifier).toBeInstanceOf(Uint8Array);
  });

  it("matches only the exact certificate subject public-key bytes", async () => {
    const provider = new NodeX509CertificateProvider();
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
    const provider = new NodeX509CertificateProvider();
    await expect(provider.inspect(Uint8Array.of(0x30, 0x00))).rejects.toThrow();
    await expect(
      provider.inspect(new Uint8Array(1024 * 1024 + 1)),
    ).rejects.toThrow(/maxBytes/);
  });
});
