import type { PAdESBaselineBBInput } from "./baseline-bb.js";
import { evaluatePAdESBaselineBB } from "./baseline-bb.js";
import type {
  PAdESProfileValidationResult,
  VerificationStatus,
} from "../validation/types.js";

/** B-T extends the B-B requirements with independently validated trusted time. */
export interface PAdESBaselineBTInput extends PAdESBaselineBBInput {
  readonly timestampStatus: VerificationStatus;
}

/** Shared fail-closed evaluator for PAdES Baseline B-T. */
export function evaluatePAdESBaselineBT(
  input: PAdESBaselineBTInput,
): PAdESProfileValidationResult {
  const baseline = evaluatePAdESBaselineBB(input);
  const diagnostics = [...baseline.diagnostics];
  if (input.timestampStatus === "invalid") {
    diagnostics.push(
      Object.freeze({
        code: "PADES_BT_TIMESTAMP_INVALID",
        severity: "error" as const,
        message:
          "PAdES Baseline B-T signature-time-stamp token validation failed.",
      }),
    );
  } else if (
    input.timestampStatus === "indeterminate" ||
    input.timestampStatus === "unsupported"
  ) {
    diagnostics.push(
      Object.freeze({
        code: "PADES_BT_TIMESTAMP_INDETERMINATE",
        severity: "error" as const,
        message:
          "The signature-time-stamp token could not be fully validated under explicit TSA signature and trust policy.",
      }),
    );
  }
  const status =
    baseline.status !== "conformant"
      ? baseline.status
      : input.timestampStatus === "valid"
        ? "conformant"
        : input.timestampStatus === "invalid"
          ? "non-conformant"
          : "indeterminate";
  return Object.freeze({
    status,
    profileId: "B-T",
    diagnostics: Object.freeze(diagnostics),
  });
}
