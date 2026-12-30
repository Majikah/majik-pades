import { readFile } from "node:fs/promises";
import { beforeAll, describe, expect, it } from "vitest";
import { MajikX509CertificateProvider } from "../../../src/adapters/majik-x509/certificate-provider.js";
import { MajikX509TrustProvider } from "../../../src/adapters/majik-x509/trust-provider.js";

let certificate: Uint8Array;
let validationTime: Date;

beforeAll(async () => {
  certificate = new Uint8Array(
    await readFile(
      new URL("../../fixtures/certificates/ed25519-signer.der", import.meta.url),
    ),
  );
  const metadata = await new MajikX509CertificateProvider().inspect(certificate);
  validationTime = new Date(
    metadata.notBefore.getTime() +
      Math.floor((metadata.notAfter.getTime() - metadata.notBefore.getTime()) / 2),
  );
});

describe("MajikX509TrustProvider", () => {
  it("does not promote a signer or embedded certificate to a trust anchor", async () => {
    const result = await new MajikX509TrustProvider().validate({
      certificate,
      intermediates: [],
      trustAnchors: [],
      validationTime,
    });

    expect(result.status).toBe("indeterminate");
    expect(result.chain).toEqual([]);
    expect(result.diagnostics).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ code: "no-trust-anchors" }),
      ]),
    );
    expect(result.revocationStatus).toBe("not-evaluated");
  });

  it("returns indeterminate rather than trusting malformed trust input", async () => {
    const result = await new MajikX509TrustProvider().validate({
      certificate,
      intermediates: [],
      trustAnchors: [Uint8Array.of(0x30, 0x00)],
      validationTime,
    });

    expect(result.status).toBe("indeterminate");
    expect(result.chain).toEqual([]);
    expect(result.diagnostics).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          code: "MAJIK_X509_VALIDATION_ERROR",
          severity: "warning",
        }),
      ]),
    );
  });

  it("does not report a positive revocation result when evidence verification is missing", async () => {
    const provider = new MajikX509TrustProvider({
      revocation: { mode: "required" },
    });
    const result = await provider.validate({
      certificate,
      intermediates: [],
      trustAnchors: [],
      validationTime,
      revocationEvidence: [],
    });

    expect(result.status).toBe("indeterminate");
    expect(result.revocationStatus).not.toBe("good");
  });
});
