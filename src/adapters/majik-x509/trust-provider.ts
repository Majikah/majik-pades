import {
  createTrustAnchorFromCertificate,
  validateCertificatePath,
} from "@majikah/majik-x509";
import type {
  CertificatePathLimits,
  CertificatePathPolicy,
  RevocationEvidenceDecision,
  RevocationEvidenceRequest,
  RevocationEvidenceVerifier,
  RevocationPolicy,
  VerifyCertificateSignatureOptions,
} from "@majikah/majik-x509";
import type {
  TrustProvider,
  TrustValidationInput,
  TrustValidationResult,
} from "../../core/certificate/trust-provider.js";
import { SECURITY_LIMITS } from "../../core/security/limits.js";
import type { TrustDiagnostic } from "../../core/certificate/types.js";

const MAX_VALIDATION_COLLECTION_BYTES = 16 * 1_048_576;

/**
 * Application-supplied CRL/OCSP evidence verifier for MajikX509 path validation.
 * Raw evidence is not trusted until this verifier authenticates and evaluates it.
 */
export interface MajikX509RevocationEvidenceVerifier {
  /**
   * Verify revocation evidence for one certificate.
   * @param request Target certificate, issuer context, and explicit validation time.
   * @param evidence DER-encoded OCSPResponse and/or CertificateList values.
   * @returns A verified and freshness-checked revocation decision.
   */
  verify(
    request: RevocationEvidenceRequest,
    evidence: readonly Uint8Array[],
  ): Promise<RevocationEvidenceDecision>;
}

/** Optional MajikX509 PKIX policy and revocation configuration for PAdES. */
export interface MajikX509TrustProviderOptions {
  /** RFC 5280 certificate-policy and extended/key-usage requirements. */
  readonly policy?: CertificatePathPolicy;
  /** Explicit signature-profile policy used to verify certificate signatures. */
  readonly signature?: VerifyCertificateSignatureOptions;
  /** Lowerable path-construction limits. Package ceilings cannot be raised. */
  readonly limits?: CertificatePathLimits;
  /** Explicit revocation behavior; the default is path validation without revocation. */
  readonly revocation?: Readonly<{
    /** Require successfully verified revocation evidence for each non-anchor certificate. */
    readonly mode: "disabled" | "required";
    /** Application-owned CRL/OCSP verifier. Required for a positive revocation result. */
    readonly verifier?: MajikX509RevocationEvidenceVerifier;
  }>;
}

/**
 * PAdES TrustProvider adapter backed by MajikX509's RFC 5280 path validator.
 *
 * Only explicitly supplied trustAnchors are treated as anchors. This adapter
 * performs no network access, AIA discovery, system-store lookup, or evidence fetching.
 */
export class MajikX509TrustProvider implements TrustProvider {
  readonly #policy: CertificatePathPolicy | undefined;
  readonly #signature: VerifyCertificateSignatureOptions | undefined;
  readonly #limits: CertificatePathLimits | undefined;
  readonly #revocationMode: "disabled" | "required";
  readonly #revocationVerifier: MajikX509RevocationEvidenceVerifier | undefined;

  /**
   * Create an immutable PKIX trust adapter.
   * @param options Caller-selected path, signature, resource, and revocation policy.
   */
  constructor(options: MajikX509TrustProviderOptions = {}) {
    if (options === null || typeof options !== "object") {
      throw new TypeError(
        "MajikX509 trust-provider options must be an object.",
      );
    }
    const policy = options.policy;
    const signature = options.signature;
    const limits = options.limits;
    const revocation = options.revocation;
    this.#policy =
      policy === undefined ? undefined : snapshotPathPolicy(policy);
    this.#signature =
      signature === undefined ? undefined : Object.freeze({ ...signature });
    this.#limits =
      limits === undefined ? undefined : Object.freeze({ ...limits });
    this.#revocationMode = revocation?.mode ?? "disabled";
    if (
      this.#revocationMode !== "disabled" &&
      this.#revocationMode !== "required"
    ) {
      throw new TypeError("Revocation mode must be disabled or required.");
    }
    this.#revocationVerifier = revocation?.verifier;
    if (
      this.#revocationVerifier !== undefined &&
      typeof this.#revocationVerifier.verify !== "function"
    ) {
      throw new TypeError(
        "MajikX509 revocation verifier must expose verify(request, evidence).",
      );
    }
    Object.freeze(this);
  }

  /**
   * Validate a signer certificate against caller-supplied path material.
   * @param input Certificate, intermediates, trust anchors, evidence, and validation time.
   * @returns PKIX path and revocation results in the PAdES trust-provider contract.
   */
  async validate(input: TrustValidationInput): Promise<TrustValidationResult> {
    try {
      const certificate = snapshotCertificate(
        input.certificate,
        "Target certificate",
      );
      const intermediates = snapshotCertificates(
        input.intermediates,
        "Intermediate certificates",
        SECURITY_LIMITS.maxX509CertificateBytes,
      );
      const trustAnchors = snapshotCertificates(
        input.trustAnchors,
        "Trust anchors",
        SECURITY_LIMITS.maxX509CertificateBytes,
      );
      const evidence = snapshotCertificates(
        input.revocationEvidence ?? [],
        "Revocation evidence",
        MAX_VALIDATION_COLLECTION_BYTES,
      );
      if (
        !(input.validationTime instanceof Date) ||
        !Number.isFinite(input.validationTime.getTime())
      ) {
        throw new TypeError(
          "A valid explicit certificate validationTime is required.",
        );
      }

      const anchors = trustAnchors.map((anchor) =>
        createTrustAnchorFromCertificate(anchor),
      );
      const revocation: RevocationPolicy = Object.freeze({
        mode: this.#revocationMode,
        ...(this.#revocationVerifier === undefined
          ? {}
          : {
              verifier: createRevocationVerifier(
                this.#revocationVerifier,
                evidence,
              ),
            }),
      });

      const result = await validateCertificatePath({
        target: certificate,
        intermediates,
        trustAnchors: anchors,
        validationTime: new Date(input.validationTime.getTime()),
        ...(this.#policy === undefined ? {} : { policy: this.#policy }),
        ...(this.#signature === undefined
          ? {}
          : { signature: this.#signature }),
        ...(this.#limits === undefined ? {} : { limits: this.#limits }),
        revocation,
      });

      const chain = result.path.map((entry) => new Uint8Array(entry.der));
      const anchorCertificate = result.trustAnchor?.certificate?.der;
      if (
        anchorCertificate !== undefined &&
        !chain.some((entry) => equalBytes(entry, anchorCertificate))
      ) {
        chain.push(new Uint8Array(anchorCertificate));
      }
      const severity: TrustDiagnostic["severity"] =
        result.status === "valid"
          ? "info"
          : result.status === "invalid"
            ? "error"
            : "warning";

      return Object.freeze({
        status: result.status,
        chain: Object.freeze(chain),
        diagnostics: Object.freeze(
          result.issues.map((issue) =>
            Object.freeze({
              code: issue.code,
              severity,
              message: issue.message,
            }),
          ),
        ),
        revocationStatus:
          result.revocationStatus === "not-checked"
            ? "not-evaluated"
            : result.revocationStatus,
      });
    } catch (error: unknown) {
      const message =
        error instanceof Error
          ? error.message
          : "MajikX509 PKIX validation failed unexpectedly.";
      return Object.freeze({
        status: "indeterminate",
        chain: Object.freeze([]),
        diagnostics: Object.freeze([
          Object.freeze({
            code: "MAJIK_X509_VALIDATION_ERROR",
            severity: "warning" as const,
            message,
          }),
        ]),
        revocationStatus: "indeterminate",
      });
    }
  }
}

function createRevocationVerifier(
  verifier: MajikX509RevocationEvidenceVerifier,
  evidence: readonly Uint8Array[],
): RevocationEvidenceVerifier {
  return Object.freeze({
    verify: async (request: RevocationEvidenceRequest) =>
      verifier.verify(
        request,
        Object.freeze(evidence.map((entry) => new Uint8Array(entry))),
      ),
  });
}

function snapshotPathPolicy(
  input: CertificatePathPolicy,
): CertificatePathPolicy {
  if (input === null || typeof input !== "object") {
    throw new TypeError("MajikX509 path policy must be an object.");
  }
  return Object.freeze({
    ...input,
    ...(input.initialPolicies === undefined
      ? {}
      : { initialPolicies: Object.freeze([...input.initialPolicies]) }),
    ...(input.requiredExtendedKeyUsages === undefined
      ? {}
      : {
          requiredExtendedKeyUsages: Object.freeze([
            ...input.requiredExtendedKeyUsages,
          ]),
        }),
    ...(input.requiredKeyUsages === undefined
      ? {}
      : { requiredKeyUsages: Object.freeze([...input.requiredKeyUsages]) }),
  });
}

function snapshotCertificates(
  inputs: readonly Uint8Array[],
  label: string,
  maxBytesPerEntry: number,
): Uint8Array[] {
  if (!Array.isArray(inputs) || inputs.length > 1_024) {
    throw new TypeError(
      label + " must be a bounded array of DER byte sequences.",
    );
  }
  let aggregateBytes = 0;
  return inputs.map((input: Uint8Array) => {
    if (
      !(input instanceof Uint8Array) ||
      input.byteLength === 0 ||
      input.byteLength > maxBytesPerEntry
    ) {
      throw new TypeError(label + " contains an empty or oversized DER value.");
    }
    const copy = new Uint8Array(input);
    aggregateBytes += copy.byteLength;
    if (aggregateBytes > MAX_VALIDATION_COLLECTION_BYTES) {
      throw new RangeError(
        label + " exceed the aggregate 16 MiB validation limit.",
      );
    }
    return copy;
  });
}

function snapshotCertificate(input: Uint8Array, label: string): Uint8Array {
  if (
    !(input instanceof Uint8Array) ||
    input.byteLength === 0 ||
    input.byteLength > SECURITY_LIMITS.maxX509CertificateBytes
  ) {
    throw new TypeError(
      label + " must be non-empty DER bytes within the certificate byte limit.",
    );
  }
  return new Uint8Array(input);
}

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) {
    difference |= left[index]! ^ right[index]!;
  }
  return difference === 0;
}

Object.freeze(MajikX509TrustProvider.prototype);
Object.freeze(MajikX509TrustProvider);
