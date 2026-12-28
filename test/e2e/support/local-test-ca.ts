import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { X509Certificate } from "node:crypto";
import type {
  TrustProvider,
  TrustValidationInput,
  TrustValidationResult,
} from "../../../src/core/certificate/trust-provider.js";

const OPENSSL_BIN = process.env.PADES_OPENSSL_BIN ?? "openssl";
const MAX_OPENSSL_OUTPUT_BYTES = 2 * 1024 * 1024;
const MAX_TEST_CSR_BYTES = 1024 * 1024;
const MAX_TEST_CA_LIFETIME_DAYS = 30;

const CA_EXTENSIONS = [
  "[ca_certificate]",
  "basicConstraints=critical,CA:TRUE,pathlen:0",
  "keyUsage=critical,keyCertSign,cRLSign",
  "subjectKeyIdentifier=hash",
  "authorityKeyIdentifier=keyid:always",
  "",
  "[signer_certificate]",
  "basicConstraints=critical,CA:FALSE",
  "keyUsage=critical,digitalSignature,nonRepudiation",
  "subjectKeyIdentifier=hash",
  "authorityKeyIdentifier=keyid,issuer",
  "",
].join("\n");

const NO_SIGNING_USAGE_EXTENSIONS = [
  "[signer_certificate]",
  "basicConstraints=critical,CA:FALSE",
  "keyUsage=critical,keyEncipherment",
  "subjectKeyIdentifier=hash",
  "authorityKeyIdentifier=keyid,issuer",
  "",
].join("\n");

export type LocalTestCertificateProfile =
  | "signer"
  | "ca"
  | "no-signing-usage";

export interface LocalTestCertificateOptions {
  readonly profile?: LocalTestCertificateProfile;
  readonly validityDays?: number;
}

export interface LocalIssuedCertificate {
  readonly der: Uint8Array;
  readonly pem: string;
  readonly path: string;
  readonly profile: LocalTestCertificateProfile;
}

/** Test-only local OpenSSL CA with ephemeral keys and an explicit trust provider. */
export interface LocalExternalTestSigner {
  readonly privateKeyPath: string;
  readonly certificate: LocalIssuedCertificate;
}

export interface LocalTestCertificateAuthority {
  readonly directory: string;
  /** Whether the configured OpenSSL provider exposes ML-DSA-65. */
  readonly supportsMlDsa65: boolean;
  readonly rootCertificateDer: Uint8Array;
  readonly rootCertificatePem: string;
  readonly rootCertificatePath: string;
  readonly trustProvider: TrustProvider;
  issue(
    csrDer: Uint8Array,
    options?: LocalTestCertificateOptions,
  ): Promise<LocalIssuedCertificate>;
  /** Create a separate OpenSSL Ed25519 identity for third-party signer interoperability tests. */
  createExternalSigner(): Promise<LocalExternalTestSigner>;
  dispose(): Promise<void>;
}

/**
 * Create an ephemeral Ed25519 root CA.
 *
 * The CA consumes real DER PKCS#10 requests produced by MajikPAdES. OpenSSL
 * verifies proof of possession and performs X.509 issuance. CA private keys
 * live only in a private temporary directory and are removed by dispose().
 */
export async function createLocalTestCertificateAuthority(): Promise<LocalTestCertificateAuthority> {
  const directory = await mkdtemp(join(tmpdir(), "majik-pades-e2e-ca-"));
  const rootKeyPath = join(directory, "root-ca.key.pem");
  const rootPemPath = join(directory, "root-ca.cert.pem");
  const rootDerPath = join(directory, "root-ca.cert.der");
  const extensionPath = join(directory, "certificate-extensions.cnf");
  const configuredOpenSslConfigPath = process.env.PADES_OPENSSL_CONF?.trim();
  const opensslConfigPath = configuredOpenSslConfigPath
    ? resolve(configuredOpenSslConfigPath)
    : join(directory, "openssl-e2e.cnf");
  const runOpenSslWithConfig = (arguments_: readonly string[]): Promise<string> =>
    runOpenSsl(arguments_, opensslConfigPath);

  try {
    if (!configuredOpenSslConfigPath) {
      await writePrivateFile(
        opensslConfigPath,
        [
          "# Isolated configuration for the MajikPAdES E2E CA.",
          "[req]",
          "distinguished_name = req_distinguished_name",
          "prompt = no",
          "",
          "[req_distinguished_name]",
          "",
        ].join("\n"),
      );
    }
    await runOpenSslWithConfig(["version"]);
    let supportsMlDsa65 = false;
    try {
      const publicKeyAlgorithms = await runOpenSslWithConfig([
        "list",
        "-public-key-algorithms",
      ]);
      supportsMlDsa65 = /(?:ML-DSA-65|MLDSA65)/i.test(publicKeyAlgorithms);
    } catch {
      supportsMlDsa65 = false;
    }
    await writePrivateFile(extensionPath, CA_EXTENSIONS);
    await runOpenSslWithConfig([
      "genpkey",
      "-algorithm",
      "ED25519",
      "-out",
      rootKeyPath,
    ]);
    await runOpenSslWithConfig([
      "req",
      "-new",
      "-x509",
      "-key",
      rootKeyPath,
      "-out",
      rootPemPath,
      "-days",
      String(MAX_TEST_CA_LIFETIME_DAYS),
      "-subj",
      "/C=PH/O=MajikPAdES E2E/CN=MajikPAdES E2E Test Root",
      "-addext",
      "basicConstraints=critical,CA:TRUE,pathlen:0",
      "-addext",
      "keyUsage=critical,keyCertSign,cRLSign",
      "-addext",
      "subjectKeyIdentifier=hash",
      "-addext",
      "authorityKeyIdentifier=keyid:always",
    ]);
    await runOpenSslWithConfig([
      "x509",
      "-in",
      rootPemPath,
      "-outform",
      "DER",
      "-out",
      rootDerPath,
    ]);

    const rootCertificateDer = new Uint8Array(await readFile(rootDerPath));
    const rootCertificatePem = await readFile(rootPemPath, "utf8");
    const rootX509 = new X509Certificate(Buffer.from(rootCertificateDer));
    if (!rootX509.ca || !rootX509.verify(rootX509.publicKey)) {
      throw new TypeError("OpenSSL did not produce a valid self-signed test CA certificate.");
    }

    let serial = 1;
    const issue = async (
      csrDer: Uint8Array,
      options: LocalTestCertificateOptions = {},
    ): Promise<LocalIssuedCertificate> => {
      if (!(csrDer instanceof Uint8Array) || csrDer.length === 0) {
        throw new TypeError("The local test CA requires non-empty DER PKCS#10 bytes.");
      }
      if (csrDer.length > MAX_TEST_CSR_BYTES) {
        throw new RangeError("The local test CA CSR exceeds the one-megabyte E2E limit.");
      }
      const profile = options.profile ?? "signer";
      const validityDays = options.validityDays ?? 7;
      if (
        !Number.isSafeInteger(validityDays) ||
        validityDays < 1 ||
        validityDays > MAX_TEST_CA_LIFETIME_DAYS
      ) {
        throw new RangeError("The test certificate lifetime must be between 1 and 30 days.");
      }
      if (
        profile !== "signer" &&
        profile !== "ca" &&
        profile !== "no-signing-usage"
      ) {
        throw new TypeError("Unsupported local test certificate profile.");
      }

      const id = serial;
      serial += 1;
      const requestPath = join(directory, "request-" + id + ".csr.der");
      const certificatePemPath = join(directory, "signer-" + id + ".cert.pem");
      const certificateDerPath = join(directory, "signer-" + id + ".cert.der");
      const profileName = profile === "ca" ? "ca_certificate" : "signer_certificate";
      const issuanceExtensionPath = profile === "no-signing-usage"
        ? join(directory, "no-signing-usage-" + id + ".cnf")
        : extensionPath;

      await writePrivateFile(requestPath, csrDer);
      if (profile === "no-signing-usage") {
        await writePrivateFile(issuanceExtensionPath, NO_SIGNING_USAGE_EXTENSIONS);
      }

      // The CA refuses to issue unless OpenSSL validates the CSR's own signature.
      await runOpenSslWithConfig([
        "req",
        "-inform",
        "DER",
        "-in",
        requestPath,
        "-verify",
        "-noout",
      ]);
      await runOpenSslWithConfig([
        "x509",
        "-req",
        "-inform",
        "DER",
        "-in",
        requestPath,
        "-CA",
        rootPemPath,
        "-CAkey",
        rootKeyPath,
        "-set_serial",
        "0x" + id.toString(16),
        "-days",
        String(validityDays),
        "-extfile",
        issuanceExtensionPath,
        "-extensions",
        profileName,
        "-out",
        certificatePemPath,
      ]);
      await runOpenSslWithConfig([
        "x509",
        "-in",
        certificatePemPath,
        "-outform",
        "DER",
        "-out",
        certificateDerPath,
      ]);
      await runOpenSslWithConfig([
        "verify",
        "-CAfile",
        rootPemPath,
        certificatePemPath,
      ]);

      const der = new Uint8Array(await readFile(certificateDerPath));
      const pem = await readFile(certificatePemPath, "utf8");
      const x509 = new X509Certificate(Buffer.from(der));
      if (
        !x509.checkIssued(rootX509) ||
        !x509.verify(rootX509.publicKey)
      ) {
        throw new TypeError("The local test CA issued a certificate with an invalid issuer signature.");
      }
      return Object.freeze({
        der,
        pem,
        path: certificateDerPath,
        profile,
      });
    };

    const createExternalSigner = async (): Promise<LocalExternalTestSigner> => {
      const id = serial;
      const privateKeyPath = join(directory, "pyhanko-external-" + id + ".key.pem");
      const requestPemPath = join(directory, "pyhanko-external-" + id + ".csr.pem");
      const requestDerPath = join(directory, "pyhanko-external-" + id + ".csr.der");
      await runOpenSslWithConfig([
        "genpkey",
        "-algorithm",
        "ED25519",
        "-out",
        privateKeyPath,
      ]);
      await runOpenSslWithConfig([
        "req",
        "-new",
        "-key",
        privateKeyPath,
        "-out",
        requestPemPath,
        "-subj",
        "/C=PH/O=Majikah Solutions E2E/OU=Independent Validator/CN=pyHanko External E2E Signer " + id,
      ]);
      await runOpenSslWithConfig([
        "req",
        "-in",
        requestPemPath,
        "-outform",
        "DER",
        "-out",
        requestDerPath,
      ]);
      const certificate = await issue(
        new Uint8Array(await readFile(requestDerPath)),
      );
      return Object.freeze({ privateKeyPath, certificate });
    };

    const trustProvider: TrustProvider = Object.freeze({
      async validate(input: TrustValidationInput): Promise<TrustValidationResult> {
        const validationDirectory = await mkdtemp(join(directory, "verify-"));
        try {
          if (
            !(input.certificate instanceof Uint8Array) ||
            input.certificate.length === 0 ||
            !(input.validationTime instanceof Date) ||
            !Number.isFinite(input.validationTime.getTime()) ||
            input.trustAnchors.length === 0
          ) {
            return createTrustFailure(
              input.certificate,
              "E2E_TEST_TRUST_INPUT_INVALID",
              "A certificate, validation time, and explicit test trust anchor are required.",
            );
          }

          const anchorsPem = input.trustAnchors.map(certificateToPem).join("\n");
          const intermediatesPem = input.intermediates.map(certificateToPem).join("\n");
          const anchorsPath = join(validationDirectory, "anchors.pem");
          const intermediatesPath = join(validationDirectory, "intermediates.pem");
          const targetPath = join(validationDirectory, "target.pem");
          await writePrivateFile(anchorsPath, anchorsPem);
          await writePrivateFile(targetPath, certificateToPem(input.certificate));
          if (intermediatesPem.length > 0) {
            await writePrivateFile(intermediatesPath, intermediatesPem);
          }

          const arguments_: string[] = [
            "verify",
            "-CAfile",
            anchorsPath,
            "-attime",
            String(Math.floor(input.validationTime.getTime() / 1000)),
            "-show_chain",
          ];
          if (intermediatesPem.length > 0) {
            arguments_.push("-untrusted", intermediatesPath);
          }
          arguments_.push(targetPath);

          try {
            await runOpenSslWithConfig(arguments_);
            return Object.freeze({
              status: "valid",
              chain: Object.freeze([
                new Uint8Array(input.certificate),
                ...input.intermediates.map((item) => new Uint8Array(item)),
                ...input.trustAnchors.map((item) => new Uint8Array(item)),
              ]),
              diagnostics: Object.freeze([]),
              revocationStatus: "not-evaluated",
            });
          } catch (error: unknown) {
            return createTrustFailure(
              input.certificate,
              "E2E_TEST_CERTIFICATE_PATH_INVALID",
              errorMessage(error),
              input.intermediates,
              input.trustAnchors,
            );
          }
        } catch (error: unknown) {
          return createTrustFailure(
            input.certificate,
            "E2E_TEST_TRUST_VALIDATION_ERROR",
            errorMessage(error),
            input.intermediates,
            input.trustAnchors,
          );
        } finally {
          await rm(validationDirectory, { recursive: true, force: true });
        }
      },
    });

    return Object.freeze({
      directory,
      supportsMlDsa65,
      rootCertificateDer,
      rootCertificatePem,
      rootCertificatePath: rootPemPath,
      trustProvider,
      issue,
      createExternalSigner,
      async dispose(): Promise<void> {
        await rm(directory, { recursive: true, force: true });
      },
    });
  } catch (error: unknown) {
    await rm(directory, { recursive: true, force: true });
    throw error;
  }
}

function runOpenSsl(arguments_: readonly string[], configPath: string): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    execFile(
      OPENSSL_BIN,
      [...arguments_],
      {
        env: {
          ...process.env,
          OPENSSL_CONF: configPath,
        },
        encoding: "utf8",
        windowsHide: true,
        maxBuffer: MAX_OPENSSL_OUTPUT_BYTES,
      },
      (error, stdout, stderr) => {
        if (error) {
          reject(new Error(
            "OpenSSL command failed (" +
              [OPENSSL_BIN, ...arguments_].join(" ") +
              "): " +
              (stderr.trim() || error.message),
            { cause: error },
          ));
          return;
        }
        resolve(stdout);
      },
    );
  });
}

async function writePrivateFile(
  path: string,
  data: string | Uint8Array,
): Promise<void> {
  await writeFile(path, data, { mode: 0o600, flag: "wx" });
}

function certificateToPem(der: Uint8Array): string {
  if (!(der instanceof Uint8Array) || der.length === 0) {
    throw new TypeError("A certificate in DER form must be non-empty.");
  }
  return new X509Certificate(Buffer.from(der)).toString();
}

function createTrustFailure(
  certificate: Uint8Array,
  code: string,
  message: string,
  intermediates: readonly Uint8Array[] = [],
  anchors: readonly Uint8Array[] = [],
): TrustValidationResult {
  return Object.freeze({
    status: "invalid",
    chain: Object.freeze([
      new Uint8Array(certificate),
      ...intermediates.map((item) => new Uint8Array(item)),
      ...anchors.map((item) => new Uint8Array(item)),
    ]),
    diagnostics: Object.freeze([
      Object.freeze({
        code,
        severity: "error" as const,
        message,
      }),
    ]),
    revocationStatus: "not-evaluated",
  });
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : "Unknown OpenSSL test CA error.";
}
