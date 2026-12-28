import type { TrustDiagnostic } from "./types.js";
/** Explicit certificate-path and revocation inputs; no ambient trust discovery. */
export interface TrustValidationInput {
  readonly certificate: Uint8Array;
  readonly intermediates: readonly Uint8Array[];
  readonly trustAnchors: readonly Uint8Array[];
  readonly validationTime: Date;
  readonly revocationEvidence?: readonly Uint8Array[];
}
/** Certificate-path validation result. */
export interface TrustValidationResult {
  readonly status: "valid" | "invalid" | "indeterminate" | "unsupported";
  readonly chain: readonly Uint8Array[];
  readonly diagnostics: readonly TrustDiagnostic[];
}
/** Trust boundary that validates only against caller-supplied inputs and policy. */
export interface TrustProvider {
  validate(input: TrustValidationInput): Promise<TrustValidationResult>;
}
