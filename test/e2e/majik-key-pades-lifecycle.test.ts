import { randomBytes } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { KeyId, MajikKey } from "@majikah/majik-key";
import { MajikKeyAdapter } from "../../src/adapters/majik-key/key-provider.js";
import { MajikSignatureAdapter } from "../../src/adapters/majik-signature/signer-provider.js";
import { ALGORITHM_IDENTIFIER_REGISTRY } from "../../src/core/crypto/algorithm-registry.js";
import { NodeX509CertificateProvider } from "../../src/core/certificate/x509-provider.js";
import { createLibPdfBackend } from "../../src/adapters/libpdf-core/pdf-backend.js";
import { MajikPAdES } from "../../src/majik-pades.js";
import type {
  PAdESSignOptions,
  PAdESVerifyOptions,
  PAdESHybridVerifyOptions,
} from "../../src/protocol/v1/types.js";
import {
  createLocalTestCertificateAuthority,
  type LocalIssuedCertificate,
  type LocalTestCertificateAuthority,
} from "./support/local-test-ca.js";
import {
  runPyHankoValidation,
  signPdfWithPyHanko,
} from "./support/pyhanko.js";
import { validateWithDss } from "./support/dss-rest.js";

const SAMPLE_PDF_PATH = fileURLToPath(
  new URL("../fixtures/sample.pdf", import.meta.url),
);
const SIGNATURE_FIELD = Object.freeze({
  name: "MajikPAdES-E2E-Ed25519",
  page: 0,
  rect: Object.freeze([36, 36, 240, 92] as const),
});
const TEST_SUBJECT = Object.freeze({
  commonName: "MajikPAdES End-to-End Test Signer",
  organizationName: "Majikah Solutions E2E",
  organizationalUnitName: "Interoperability Tests",
  countryName: "PH",
  emailAddress: "pades-e2e@example.invalid",
});

interface E2EContext {
  readonly account: MajikKey;
  readonly passphrase: string;
  readonly ca: LocalTestCertificateAuthority;
  readonly csrDer: Uint8Array;
  readonly certificate: LocalIssuedCertificate;
  readonly mlDsa65Certificate?: LocalIssuedCertificate;
  readonly fixturePdf: Uint8Array;
  readonly sourcePdf: Uint8Array;
  readonly sourcePdfPath: string;
  readonly signedPdf: Uint8Array;
  readonly signedPdfPath: string;
  readonly signatureProvider: ReturnType<MajikSignatureAdapter["require"]>;
  readonly verificationOptions: PAdESVerifyOptions;
  readonly signatureByteRange: readonly [number, number, number, number];
}

let context: E2EContext | undefined;

function requireContext(): E2EContext {
  if (!context) {
    throw new Error("The real-PDF PAdES E2E lifecycle was not initialized.");
  }
  return context;
}

function signOptions(
  certificate: Uint8Array,
  fieldName: string = SIGNATURE_FIELD.name,
): PAdESSignOptions {
  return Object.freeze({
    profile: "B-B",
    certificate,
    keyId: KeyId.ED25519,
    field: Object.freeze({
      name: fieldName,
      page: 0,
      rect: Object.freeze([36, 36, 240, 92] as const),
    }),
  });
}

describe("Majik Key → PKCS#10 → local CA → real PDF → PAdES verification", () => {
  beforeAll(async () => {
    const fixturePdf = new Uint8Array(await readFile(SAMPLE_PDF_PATH));
    const sourcePdf = declarePdf17FixtureCopy(fixturePdf);
    if (
      fixturePdf.length === 0 ||
      new TextDecoder().decode(fixturePdf.subarray(0, 5)) !== "%PDF-"
    ) {
      throw new TypeError("test/fixtures/sample.pdf is missing or is not a PDF.");
    }

    const mnemonic = await MajikKey.generateMnemonic();
    const passphrase = "MajikPAdES-E2E-" + randomBytes(32).toString("hex");
    const account = await MajikKey.create(
      mnemonic,
      passphrase,
      "MajikPAdES E2E " + randomBytes(8).toString("hex"),
      { keys: [KeyId.ML_DSA_65] },
    );
    let ca: LocalTestCertificateAuthority | undefined;

    try {
      const testCa = ca = await createLocalTestCertificateAuthority();
      const request = await MajikPAdES.createCertificateSigningRequest(account, {
        keyId: KeyId.ED25519,
        subject: TEST_SUBJECT,
      });
      const certificate = await testCa.issue(request.der);
      const certificateMetadata = await new NodeX509CertificateProvider().inspect(
        certificate.der,
      );
      expect(certificateMetadata.isCa).toBe(false);
      expect(certificateMetadata.keyUsage).toContain("digitalSignature");
      expect(certificateMetadata.keyUsage).toContain("contentCommitment");

      let mlDsa65Certificate: LocalIssuedCertificate | undefined;
      if (testCa.supportsMlDsa65) {
        const mlDsa65Request = await MajikPAdES.createCertificateSigningRequest(
          account,
          {
            keyId: KeyId.ML_DSA_65,
            subject: {
              commonName: "MajikPAdES ML-DSA-65 End-to-End Test Signer",
              organizationName: "Majikah Solutions E2E",
              organizationalUnitName: "Interoperability Tests",
              countryName: "PH",
            },
          },
        );
        mlDsa65Certificate = await testCa.issue(mlDsa65Request.der);
        const mlDsa65Metadata = await new NodeX509CertificateProvider().inspect(
          mlDsa65Certificate.der,
        );
        expect(mlDsa65Metadata.publicKeyAlgorithm.oid).toBe(
          "2.16.840.1.101.3.4.3.18",
        );
        expect(mlDsa65Metadata.isCa).toBe(false);
        expect(mlDsa65Metadata.keyUsage).toContain("digitalSignature");
        expect(mlDsa65Metadata.keyUsage).toContain("contentCommitment");
      }

      const sourcePdfPath = join(testCa.directory, "sample-source-pdf-1.7.pdf");
      await writeFile(sourcePdfPath, sourcePdf);
      const signed = await MajikPAdES.sign(
        sourcePdf,
        account,
        signOptions(certificate.der),
      );
      const signedPdf = new Uint8Array(signed.document);
      const pdfBackend = await createLibPdfBackend();
      const snapshot = await pdfBackend.inspect(signedPdf);
      if (snapshot.signatures.length !== 1) {
        throw new Error(
          "The real PDF backend did not find exactly one signature after signing.",
        );
      }

      const signatureProvider = new MajikSignatureAdapter(
        new MajikKeyAdapter(account),
        ALGORITHM_IDENTIFIER_REGISTRY,
      ).require(KeyId.ED25519);
      const verificationOptions: PAdESVerifyOptions = Object.freeze({
        signatureProviders: Object.freeze([signatureProvider]),
        trustProvider: testCa.trustProvider,
        trustAnchors: Object.freeze([new Uint8Array(testCa.rootCertificateDer)]),
        validationTime: new Date(),
      });
      const signedPdfPath = join(testCa.directory, "sample-signed.pdf");
      await writeFile(signedPdfPath, signedPdf);

      context = Object.freeze({
        account,
        passphrase,
        ca: testCa,
        csrDer: new Uint8Array(request.der),
        certificate,
        ...(mlDsa65Certificate === undefined ? {} : { mlDsa65Certificate }),
        fixturePdf,
        sourcePdf,
        sourcePdfPath,
        signedPdf,
        signedPdfPath,
        signatureProvider,
        verificationOptions,
        signatureByteRange: snapshot.signatures[0]!.byteRange,
      });
    } catch (error: unknown) {
      account.lock();
      if (ca) await ca.dispose();
      throw error;
    }
  }, 120_000);

  afterAll(async () => {
    if (!context) return;
    context.account.lock();
    await context.ca.dispose();
    context = undefined;
  });

  it("generates a fresh Majik Key, DER CSR, CA-issued certificate, and signs the sample.pdf fixture", async () => {
    const state = requireContext();
    expect(new TextDecoder().decode(state.fixturePdf.subarray(0, 8))).toBe("%PDF-1.4");
    expect(new TextDecoder().decode(state.sourcePdf.subarray(0, 8))).toBe("%PDF-1.7");
    expect(state.sourcePdf.subarray(8)).toEqual(state.fixturePdf.subarray(8));
    expect(state.account.isLocked).toBe(false);
    expect(state.csrDer).toBeInstanceOf(Uint8Array);
    expect(state.csrDer.length).toBeGreaterThan(0);
    expect(state.certificate.der).toBeInstanceOf(Uint8Array);
    expect(state.certificate.der.length).toBeGreaterThan(0);
    expect(state.certificate.pem).toContain("BEGIN CERTIFICATE");
    expect(state.signedPdf.length).toBeGreaterThan(state.sourcePdf.length);
    expect(state.signedPdf.subarray(0, state.sourcePdf.length)).toEqual(
      state.sourcePdf,
    );
    expect(state.signedPdfPath).toContain("sample-signed.pdf");
  });

  it("signs and verifies a real two-revision Ed25519 + ML-DSA-65 PAdES document when OpenSSL supports ML-DSA-65", async (testContext) => {
    const state = requireContext();
    if (!state.mlDsa65Certificate) {
      testContext.skip();
      return;
    }

    const ed25519FieldName = "MajikPAdES-E2E-Hybrid-Ed25519";
    const mlDsa65FieldName = "MajikPAdES-E2E-Hybrid-MLDSA65";
    const signed = await MajikPAdES.signHybrid(state.sourcePdf, state.account, {
      certificates: {
        ed25519: state.certificate.der,
        mlDsa65: state.mlDsa65Certificate.der,
      },
      ed25519: {
        profile: "B-B",
        field: {
          name: ed25519FieldName,
          page: 0,
          rect: [36, 36, 240, 92],
        },
      },
      mlDsa65: {
        profile: "B-B",
        field: {
          name: mlDsa65FieldName,
          page: 0,
          rect: [36, 36, 240, 92],
        },
      },
    });

    const verificationOptions: PAdESHybridVerifyOptions = Object.freeze({
      ed25519FieldName,
      mlDsa65FieldName,
      trustProvider: state.ca.trustProvider,
      trustAnchors: Object.freeze([
        new Uint8Array(state.ca.rootCertificateDer),
      ]),
      validationTime: new Date(),
    });
    const report = await MajikPAdES.verifyHybrid(
      signed.document,
      verificationOptions,
    );
    expect(report.overall).toBe("valid");
    expect(report.ed25519.pdfIntegrity).toBe("valid");
    expect(report.ed25519.cryptographicSignature).toBe("valid");
    expect(report.ed25519.certificatePath).toBe("valid");
    expect(report.ed25519.profileConformance).toBe("valid");
    expect(report.mlDsa65.pdfIntegrity).toBe("valid");
    expect(report.mlDsa65.cryptographicSignature).toBe("valid");
    expect(report.mlDsa65.certificatePath).toBe("valid");
    expect(report.mlDsa65.profileConformance).toBe("valid");

    const backend = await createLibPdfBackend();
    const snapshot = await backend.inspect(signed.document);
    expect(snapshot.signatures).toHaveLength(2);
    expect(snapshot.signatures[0]?.fieldName).toBe(ed25519FieldName);
    expect(snapshot.signatures[1]?.fieldName).toBe(mlDsa65FieldName);
  }, 120_000);

  it("verifies PDF integrity, the Ed25519 CMS signature, the explicit CA path, and B-B conformance", async () => {
    const state = requireContext();
    const reports = await MajikPAdES.verify(
      state.signedPdf,
      state.verificationOptions,
    );
    expect(reports).toHaveLength(1);
    expect(reports[0]?.signatureFieldName).toBe(SIGNATURE_FIELD.name);
    expect(reports[0]?.pdfIntegrity).toBe("valid");
    expect(reports[0]?.cryptographicSignature).toBe("valid");
    expect(reports[0]?.certificatePath).toBe("valid");
    expect(reports[0]?.profileId).toBe("B-B");
    expect(reports[0]?.profileConformance).toBe("valid");
    expect(reports[0]?.overall).toBe("valid");
  });

  it("does not treat an embedded certificate as a trust anchor", async () => {
    const state = requireContext();
    const reports = await MajikPAdES.verify(state.signedPdf, {
      signatureProviders: [state.signatureProvider],
    });
    expect(reports).toHaveLength(1);
    expect(reports[0]?.pdfIntegrity).toBe("valid");
    expect(reports[0]?.cryptographicSignature).toBe("valid");
    expect(reports[0]?.certificatePath).toBe("indeterminate");
    // `overall` covers PDF/CMS/PAdES validity; trust is reported separately.
    expect(reports[0]?.overall).toBe("valid");
  });

  it("reports a cryptographically unsupported result when no verification provider is enabled", async () => {
    const state = requireContext();
    const reports = await MajikPAdES.verify(state.signedPdf, {
      trustProvider: state.ca.trustProvider,
      trustAnchors: [state.ca.rootCertificateDer],
      validationTime: new Date(),
    });
    expect(reports).toHaveLength(1);
    expect(reports[0]?.pdfIntegrity).toBe("valid");
    expect(reports[0]?.cryptographicSignature).toBe("unsupported");
    expect(reports[0]?.overall).toBe("indeterminate");
  });

  it("rejects CSR proof-of-possession tampering before the CA issues a certificate", async () => {
    const state = requireContext();
    const tamperedRequest = new Uint8Array(state.csrDer);
    tamperedRequest[tamperedRequest.length - 1] =
      tamperedRequest[tamperedRequest.length - 1]! ^ 0x01;
    await expect(state.ca.issue(tamperedRequest)).rejects.toThrow(/OpenSSL command failed/i);
  });

  it("rejects CSR subject manipulation even when the original proof-of-possession signature is unchanged", async () => {
    const state = requireContext();
    const tamperedRequest = new Uint8Array(state.csrDer);
    const subjectName = new TextEncoder().encode(TEST_SUBJECT.commonName);
    const subjectOffset = indexOfBytes(tamperedRequest, subjectName);
    if (subjectOffset < 0) {
      throw new Error("The generated PKCS#10 request did not contain the expected subject.");
    }
    tamperedRequest[subjectOffset] =
      tamperedRequest[subjectOffset] === 0x41 ? 0x42 : 0x41;
    await expect(state.ca.issue(tamperedRequest)).rejects.toThrow(/OpenSSL command failed/i);
  });

  it("rejects an issued certificate after DER tampering", async () => {
    const state = requireContext();
    const tamperedCertificate = new Uint8Array(state.certificate.der);
    tamperedCertificate[Math.floor(tamperedCertificate.length / 2)] =
      tamperedCertificate[Math.floor(tamperedCertificate.length / 2)]! ^ 0x01;
    await expect(
      new NodeX509CertificateProvider().inspect(tamperedCertificate),
    ).rejects.toThrow();
  });

  it("rejects malformed DER certificate input before attempting PDF signing", async () => {
    const state = requireContext();
    await expect(
      MajikPAdES.sign(
        state.sourcePdf,
        state.account,
        signOptions(Uint8Array.of(0x30, 0x00), "Malformed-Certificate"),
      ),
    ).rejects.toThrow();
  });

  it("keeps PDF signature integrity separate from an invalid CA certificate signature", async () => {
    const state = requireContext();
    const certificateWithBrokenIssuerSignature = new Uint8Array(
      state.certificate.der,
    );
    certificateWithBrokenIssuerSignature[
      certificateWithBrokenIssuerSignature.length - 1
    ] = certificateWithBrokenIssuerSignature[
      certificateWithBrokenIssuerSignature.length - 1
    ]! ^ 0x01;

    // The DER certificate remains structurally readable and still contains
    // the correct signer public key, but its issuer signature no longer verifies.
    await expect(
      new NodeX509CertificateProvider().inspect(
        certificateWithBrokenIssuerSignature,
      ),
    ).resolves.toBeDefined();

    const signed = await MajikPAdES.sign(
      state.sourcePdf,
      state.account,
      signOptions(
        certificateWithBrokenIssuerSignature,
        "Broken-Issuer-Signature",
      ),
    );
    const reports = await MajikPAdES.verify(
      signed.document,
      state.verificationOptions,
    );
    expect(reports).toHaveLength(1);
    expect(reports[0]?.pdfIntegrity).toBe("valid");
    expect(reports[0]?.cryptographicSignature).toBe("valid");
    expect(reports[0]?.certificatePath).toBe("invalid");
    expect(reports[0]?.profileConformance).toBe("valid");
    expect(reports[0]?.overall).toBe("valid");
  });

  it("rejects a certificate issued for a different Majik Key account", async () => {
    const state = requireContext();
    const foreignMnemonic = await MajikKey.generateMnemonic();
    const foreignAccount = await MajikKey.create(
      foreignMnemonic,
      "MajikPAdES-E2E-Foreign-" + randomBytes(24).toString("hex"),
      "MajikPAdES E2E Foreign Account",
      { keys: [KeyId.ML_DSA_65] },
    );
    try {
      const foreignRequest = await MajikPAdES.createCertificateSigningRequest(
        foreignAccount,
        {
          keyId: KeyId.ED25519,
          subject: { commonName: "Foreign PAdES Signer" },
        },
      );
      const foreignCertificate = await state.ca.issue(foreignRequest.der);
      await expect(
        MajikPAdES.sign(
          state.sourcePdf,
          state.account,
          signOptions(foreignCertificate.der, "Foreign-Key-Certificate"),
        ),
      ).rejects.toThrow(/certificate|public key|match/i);
    } finally {
      foreignAccount.lock();
    }
  });

  it("rejects a CA certificate as an end-entity PAdES signer certificate", async () => {
    const state = requireContext();
    const caProfileCertificate = await state.ca.issue(state.csrDer, {
      profile: "ca",
    });
    await expect(
      MajikPAdES.sign(
        state.sourcePdf,
        state.account,
        signOptions(caProfileCertificate.der, "CA-As-Signer"),
      ),
    ).rejects.toThrow(/certificate|CA|signing/i);
  });

  it("rejects a certificate that lacks digitalSignature and contentCommitment usage", async () => {
    const state = requireContext();
    const encryptionOnlyCertificate = await state.ca.issue(state.csrDer, {
      profile: "no-signing-usage",
    });
    await expect(
      MajikPAdES.sign(
        state.sourcePdf,
        state.account,
        signOptions(encryptionOnlyCertificate.der, "Encryption-Only-Certificate"),
      ),
    ).rejects.toThrow(/certificate|usage|signing/i);
  });

  it("rejects a standalone ML-DSA-65 request instead of silently treating a hybrid component as a baseline signer", async () => {
    const state = requireContext();
    await expect(
      MajikPAdES.sign(state.sourcePdf, state.account, {
        ...signOptions(state.certificate.der, "Algorithm-Mismatch"),
        keyId: KeyId.ML_DSA_65,
      }),
    ).rejects.toThrow(/algorithm|certificate|match|supported/i);
  });

  it("reports an invalid certificate path when a different root CA is supplied", async () => {
    const state = requireContext();
    const wrongCa = await createLocalTestCertificateAuthority();
    try {
      const reports = await MajikPAdES.verify(state.signedPdf, {
        ...state.verificationOptions,
        trustAnchors: [wrongCa.rootCertificateDer],
      });
      expect(reports).toHaveLength(1);
      expect(reports[0]?.pdfIntegrity).toBe("valid");
      expect(reports[0]?.cryptographicSignature).toBe("valid");
      expect(reports[0]?.certificatePath).toBe("invalid");
      // An untrusted chain does not rewrite the independent crypto/PAdES result.
      expect(reports[0]?.overall).toBe("valid");
    } finally {
      await wrongCa.dispose();
    }
  });

  it("rejects a certificate outside its validity period", async () => {
    const state = requireContext();
    const expiredAt = new Date(Date.now() + 10 * 24 * 60 * 60 * 1000);
    const reports = await MajikPAdES.verify(state.signedPdf, {
      ...state.verificationOptions,
      validationTime: expiredAt,
    });
    expect(reports).toHaveLength(1);
    expect(reports[0]?.pdfIntegrity).toBe("valid");
    expect(reports[0]?.cryptographicSignature).toBe("valid");
    expect(reports[0]?.certificatePath).toBe("invalid");
  });

  it("detects changes to bytes covered by the signature ByteRange", async () => {
    const state = requireContext();
    const tamperedPdf = new Uint8Array(state.signedPdf);
    const firstLineEnding = state.sourcePdf.indexOf(0x0a);
    if (firstLineEnding < 0 || firstLineEnding >= state.signatureByteRange[1]) {
      throw new Error("The sample PDF does not expose a safe signed header line ending.");
    }
    tamperedPdf[firstLineEnding] =
      tamperedPdf[firstLineEnding] === 0x0a ? 0x0d : 0x0a;

    const reports = await MajikPAdES.verify(
      tamperedPdf,
      state.verificationOptions,
    );
    expect(reports).toHaveLength(1);
    expect(reports[0]?.pdfIntegrity).not.toBe("valid");
    expect(reports[0]?.overall).not.toBe("valid");
  });

  it("detects mutation of the CMS bytes inside the PDF Contents gap", async () => {
    const state = requireContext();
    const tamperedPdf = new Uint8Array(state.signedPdf);
    const contentsHexOffset = state.signatureByteRange[1] + 1;
    if (contentsHexOffset >= state.signatureByteRange[2]) {
      throw new Error("The prepared PDF signature Contents gap is malformed.");
    }
    tamperedPdf[contentsHexOffset] =
      tamperedPdf[contentsHexOffset] === 0x30 ? 0x31 : 0x30;

    await expect(
      MajikPAdES.verify(tamperedPdf, state.verificationOptions),
    ).rejects.toThrow(/ASN\.1|CMS|signature/i);
  });

  it("detects mutation of the PDF ByteRange declaration", async () => {
    const state = requireContext();
    const tamperedPdf = new Uint8Array(state.signedPdf);
    const marker = new TextEncoder().encode("/ByteRange");
    const markerOffset = indexOfBytes(tamperedPdf, marker);
    if (markerOffset < 0) {
      throw new Error("The signed PDF does not contain a ByteRange declaration.");
    }
    let digitOffset = markerOffset + marker.length;
    while (
      digitOffset < tamperedPdf.length &&
      (tamperedPdf[digitOffset]! < 0x30 || tamperedPdf[digitOffset]! > 0x39)
    ) {
      digitOffset += 1;
    }
    if (digitOffset >= tamperedPdf.length) {
      throw new Error("The PDF ByteRange declaration contains no numeric field.");
    }
    tamperedPdf[digitOffset] = tamperedPdf[digitOffset] === 0x30 ? 0x31 : 0x30;

    await expect(
      MajikPAdES.verify(tamperedPdf, state.verificationOptions),
    ).rejects.toThrow(/ByteRange/i);
  });

  it("rejects a signed PDF that is truncated after certificate and CMS creation", async () => {
    const state = requireContext();
    const truncated = state.signedPdf.subarray(
      0,
      Math.max(0, state.signedPdf.length - 32),
    );
    await expect(
      MajikPAdES.verify(truncated, state.verificationOptions),
    ).rejects.toThrow(/startxref|xref|PDF/i);
  });

  it("creates and verifies a later incremental signature without rewriting the first signed revision", async () => {
    const state = requireContext();
    const secondSigned = await MajikPAdES.sign(
      state.signedPdf,
      state.account,
      signOptions(state.certificate.der, "MajikPAdES-E2E-Second-Signature"),
    );
    const reports = await MajikPAdES.verify(
      secondSigned.document,
      state.verificationOptions,
    );
    expect(reports).toHaveLength(2);
    expect(reports[0]?.pdfIntegrity).toBe("valid");
    expect(reports[1]?.pdfIntegrity).toBe("valid");
    expect(reports[1]?.overall).toBe("valid");
  });

  it("rejects reuse of an existing signature field name", async () => {
    const state = requireContext();
    await expect(
      MajikPAdES.sign(
        state.signedPdf,
        state.account,
        signOptions(state.certificate.der),
      ),
    ).rejects.toThrow();
  });

  it("rejects locked accounts before normalizing a malformed PDF input", async () => {
    const state = requireContext();
    state.account.lock();
    try {
      await expect(
        MajikPAdES.sign(
          new Blob([]),
          state.account,
          signOptions(state.certificate.der, "Locked-Account"),
        ),
      ).rejects.toThrow(/locked/i);
    } finally {
      await state.account.unlock(state.passphrase);
    }
  });

  it("still verifies a previously signed PDF after the originating Majik Key account is locked", async () => {
    const state = requireContext();
    state.account.lock();
    try {
      const reports = await MajikPAdES.verify(
        state.signedPdf,
        state.verificationOptions,
      );
      expect(reports).toHaveLength(1);
      expect(reports[0]?.pdfIntegrity).toBe("valid");
      expect(reports[0]?.cryptographicSignature).toBe("valid");
      expect(reports[0]?.certificatePath).toBe("valid");
    } finally {
      await state.account.unlock(state.passphrase);
    }
  });

  it.skipIf(
    process.env.PADES_PYHANKO_PYTHON === undefined &&
      process.env.PADES_REQUIRE_INTEROP !== "1",
  )("cross-verifies the signed PDF and test CA with independent pyHanko", async () => {
    const state = requireContext();
    const result = await runPyHankoValidation({
      python: process.env.PADES_PYHANKO_PYTHON ?? "python",
      scriptPath: fileURLToPath(new URL("./interop/pyhanko_validate.py", import.meta.url)),
      pdfPath: state.signedPdfPath,
      rootCertificatePath: state.ca.rootCertificatePath,
    });
    expect(result.signatures).toHaveLength(1);
    expect(result.signatures[0]?.intact).toBe(true);
    expect(result.signatures[0]?.valid).toBe(true);
    expect(result.signatures[0]?.trusted).toBe(true);

    // Reverse direction: pyHanko creates a separate PAdES-B-B signature
    // with its own Ed25519 key; MajikPAdES independently verifies it.
    const externalSigner = await state.ca.createExternalSigner();
    const externalPdfPath = join(state.ca.directory, "sample-pyhanko-signed.pdf");
    await signPdfWithPyHanko({
      python: process.env.PADES_PYHANKO_PYTHON ?? "python",
      scriptPath: fileURLToPath(new URL("./interop/pyhanko_sign.py", import.meta.url)),
      sourcePdfPath: state.sourcePdfPath,
      outputPdfPath: externalPdfPath,
      privateKeyPath: externalSigner.privateKeyPath,
      certificatePath: externalSigner.certificate.path,
      rootCertificatePath: state.ca.rootCertificatePath,
    });
    const externalPdf = new Uint8Array(await readFile(externalPdfPath));
    // The external certificate is issued during this test, after the shared
    // baseline verification time was captured in beforeAll. Validate its path
    // at the current time so OpenSSL does not evaluate it as not-yet-valid.
    const externalVerificationOptions: PAdESVerifyOptions = Object.freeze({
      ...state.verificationOptions,
      validationTime: new Date(),
    });
    const majikReports = await MajikPAdES.verify(
      externalPdf,
      externalVerificationOptions,
    );
    expect(majikReports).toHaveLength(1);
    expect(majikReports[0]?.pdfIntegrity).toBe("valid");
    expect(majikReports[0]?.cryptographicSignature).toBe("valid");
    expect(majikReports[0]?.certificatePath).toBe("valid");
    expect(majikReports[0]?.profileConformance).toBe("valid");

    const reverseValidation = await runPyHankoValidation({
      python: process.env.PADES_PYHANKO_PYTHON ?? "python",
      scriptPath: fileURLToPath(new URL("./interop/pyhanko_validate.py", import.meta.url)),
      pdfPath: externalPdfPath,
      rootCertificatePath: state.ca.rootCertificatePath,
    });
    expect(reverseValidation.signatures).toHaveLength(1);
    expect(reverseValidation.signatures[0]?.intact).toBe(true);
    expect(reverseValidation.signatures[0]?.valid).toBe(true);
    expect(reverseValidation.signatures[0]?.trusted).toBe(true);
  });

  it.skipIf(process.env.PADES_DSS_VALIDATION_URL === undefined)(
    "submits the same PDF to an explicitly configured local DSS validation service",
    async () => {
      const state = requireContext();
      const report = await validateWithDss({
        endpoint: process.env.PADES_DSS_VALIDATION_URL!,
        signedPdf: state.signedPdf,
        signedPdfName: "sample-signed.pdf",
      });
      expect(report.signatureCount).toBe(1);
      expect(report.cryptographicSignatures).toHaveLength(1);
      expect(report.cryptographicSignatures[0]?.intact).toBe(true);
      expect(report.cryptographicSignatures[0]?.valid).toBe(true);
    },
  );
});

function declarePdf17FixtureCopy(fixture: Uint8Array): Uint8Array {
  const originalHeader = new TextEncoder().encode("%PDF-1.4");
  if (
    fixture.length < originalHeader.length ||
    !equalBytes(fixture.subarray(0, originalHeader.length), originalHeader)
  ) {
    throw new TypeError(
      "The E2E sample.pdf fixture must have the expected PDF 1.4 header.",
    );
  }
  // PDF 1.4 syntax is a valid subset of PDF 1.7. Keep the fixture untouched
  // and declare the compatible 1.7 version only on this test-local copy.
  const upgraded = new Uint8Array(fixture);
  upgraded.set(new TextEncoder().encode("%PDF-1.7"), 0);
  return upgraded;
}

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) {
    difference |= left[index]! ^ right[index]!;
  }
  return difference === 0;
}

function indexOfBytes(haystack: Uint8Array, needle: Uint8Array): number {
  if (needle.length === 0 || needle.length > haystack.length) return -1;
  outer: for (let offset = 0; offset <= haystack.length - needle.length; offset += 1) {
    for (let index = 0; index < needle.length; index += 1) {
      if (haystack[offset + index] !== needle[index]) continue outer;
    }
    return offset;
  }
  return -1;
}
