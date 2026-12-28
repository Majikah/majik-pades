/** Result state for each independent validation dimension. */
export type VerificationStatus =
  | "valid"
  | "invalid"
  | "indeterminate"
  | "unsupported";
/** Stable machine-readable validation diagnostic. */
export interface PAdESDiagnostic {
  readonly code: string;
  readonly severity: "info" | "warning" | "error";
  readonly message: string;
}
/** Shared profile evaluation result. */
export interface PAdESProfileValidationResult {
  readonly status: "conformant" | "non-conformant" | "indeterminate";
  readonly profileId: string;
  readonly diagnostics: readonly PAdESDiagnostic[];
}
