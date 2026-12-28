import type {
  PAdESProfileValidationResult,
  VerificationStatus,
} from "../validation/types.js";

/** Revocation conclusion used by the B-LT evaluator; unknown is never treated as good. */
export type PAdESRevocationStatus =
  | "good"
  | "revoked"
  | "unknown"
  | "indeterminate"
  | "not-evaluated";

/** Independent evidence required to evaluate PAdES Baseline B-LT. */
export interface PAdESBaselineBLTInput {
  readonly baseProfileId: string | undefined;
  readonly pdfIntegrity: VerificationStatus;
  readonly cryptographicSignature: VerificationStatus;
  readonly timestamp: VerificationStatus;
  readonly signerCertificatePath: VerificationStatus;
  readonly timestampAuthorityPath: VerificationStatus;
  readonly signerRevocation: PAdESRevocationStatus;
  readonly timestampAuthorityRevocation: PAdESRevocationStatus;
  readonly dssPresent: boolean;
  readonly signerCertificateEmbedded: boolean;
  readonly timestampCertificateEmbedded: boolean;
  readonly revocationEvidencePresent: boolean;
}

/**
 * Evaluate B-LT independently from cryptographic integrity and from B-T.
 * A path is not revocation-good unless the injected TrustProvider says so explicitly.
 */
export function evaluatePAdESBaselineBLT(
  input: PAdESBaselineBLTInput,
): PAdESProfileValidationResult {
  const diagnostics: {
    code: string;
    severity: "info" | "warning" | "error";
    message: string;
  }[] = [];
  const fail = (code: string, message: string): void => {
    diagnostics.push(Object.freeze({ code, severity: "error", message }));
  };
  const uncertain = (code: string, message: string): void => {
    diagnostics.push(Object.freeze({ code, severity: "warning", message }));
  };

  if (input.baseProfileId !== "B-T") {
    fail("BLT_REQUIRES_BT", "PAdES B-LT extends a valid PAdES B-T signature.");
  }
  for (const [name, status] of [
    ["PDF integrity", input.pdfIntegrity],
    ["document cryptographic signature", input.cryptographicSignature],
    ["signature timestamp", input.timestamp],
  ] as const) {
    if (status === "invalid")
      fail(
        "BLT_BASE_" + name.toUpperCase().replace(/[^A-Z]+/g, "_") + "_INVALID",
        name + " is invalid.",
      );
    else if (status !== "valid")
      uncertain(
        "BLT_BASE_" +
          name.toUpperCase().replace(/[^A-Z]+/g, "_") +
          "_INDETERMINATE",
        name + " is not established as valid.",
      );
  }

  if (!input.dssPresent)
    fail("BLT_DSS_MISSING", "The PDF Document Security Store is missing.");
  if (!input.signerCertificateEmbedded)
    fail(
      "BLT_SIGNER_CERTIFICATE_MISSING",
      "The signer certificate required by the validation path is not embedded in DSS.",
    );
  if (!input.timestampCertificateEmbedded)
    fail(
      "BLT_TSA_CERTIFICATE_MISSING",
      "The timestamp-authority certificate required by the timestamp validation path is not embedded in DSS.",
    );
  if (!input.revocationEvidencePresent)
    fail(
      "BLT_REVOCATION_EVIDENCE_MISSING",
      "No OCSP response or CRL is embedded in DSS.",
    );

  for (const [name, pathStatus, revocation] of [
    ["signer", input.signerCertificatePath, input.signerRevocation],
    [
      "timestamp authority",
      input.timestampAuthorityPath,
      input.timestampAuthorityRevocation,
    ],
  ] as const) {
    if (pathStatus === "invalid")
      fail(
        "BLT_" + name.toUpperCase().replace(/[^A-Z]+/g, "_") + "_PATH_INVALID",
        name + " certificate path is invalid.",
      );
    else if (pathStatus !== "valid")
      uncertain(
        "BLT_" +
          name.toUpperCase().replace(/[^A-Z]+/g, "_") +
          "_PATH_INDETERMINATE",
        name + " certificate path is not established as valid.",
      );
    if (revocation === "revoked")
      fail(
        "BLT_" + name.toUpperCase().replace(/[^A-Z]+/g, "_") + "_REVOKED",
        name + " certificate path contains revoked status.",
      );
    else if (revocation !== "good")
      uncertain(
        "BLT_" +
          name.toUpperCase().replace(/[^A-Z]+/g, "_") +
          "_REVOCATION_NOT_GOOD",
        name + " revocation status is not explicitly good.",
      );
  }

  const status = diagnostics.some((item) => item.severity === "error")
    ? "non-conformant"
    : diagnostics.length > 0
      ? "indeterminate"
      : "conformant";
  return Object.freeze({
    status,
    profileId: "B-LT",
    diagnostics: Object.freeze(diagnostics),
  });
}
