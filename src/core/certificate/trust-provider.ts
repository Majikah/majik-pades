import type { TrustDiagnostic } from "./types.js";
/** Explicit certificate-path and revocation inputs; no ambient trust discovery. */
export interface TrustValidationInput {
  readonly certificate: Uint8Array;
  readonly intermediates: readonly Uint8Array[];
  readonly trustAnchors: readonly Uint8Array[];
  readonly validationTime: Date;
  /** Complete DER OCSPResponse and/or CertificateList evidence to evaluate for this path. */
  readonly revocationEvidence?: readonly Uint8Array[];
}
/** Certificate-path and revocation evaluation result. */
export interface TrustValidationResult {
  readonly status: "valid" | "invalid" | "indeterminate" | "unsupported";
  /** Ordered complete certificate path, including the target and path certificates; include the trust anchor when available as a certificate. */
  readonly chain: readonly Uint8Array[];
  readonly diagnostics: readonly TrustDiagnostic[];
  /**
   * Aggregate revocation conclusion for the target path at validationTime.
   * "good" is permitted only after verifying response/CRL signatures, responder
   * authorization, certificate scope, freshness, and status for the applicable
   * certificates. Missing or unprocessed evidence must not be reported as good.
   * Optional to preserve B-B/B-T provider compatibility; B-LT requires "good".
   */
  readonly revocationStatus?:
    | "good"
    | "revoked"
    | "unknown"
    | "indeterminate"
    | "not-evaluated";
}
/** Trust boundary that validates only against caller-supplied inputs and policy. */
export interface TrustProvider {
  validate(input: TrustValidationInput): Promise<TrustValidationResult>;
}
