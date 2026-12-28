import type {
  PAdESDiagnostic,
  PAdESProfileValidationResult,
  VerificationStatus,
} from "../validation/types.js";
import type { PAdESRevocationStatus } from "./baseline-blt.js";

/** One original signer signature that must already satisfy B-LT. */
export interface PAdESBaselineBLTASignatureInput {
  readonly fieldName: string;
  readonly profileId: string;
  readonly subFilter: string;
  readonly status: VerificationStatus;
}

/** One document timestamp in the archival sequence. */
export interface PAdESBaselineBLTADocumentTimeStampInput {
  readonly fieldName: string;
  readonly revision: number;
  readonly generationTime?: Date;
  readonly status: VerificationStatus;
  readonly revocationStatus: PAdESRevocationStatus;
  readonly validationMaterialEmbedded: boolean;
  readonly revocationEvidenceEmbedded: boolean;
  readonly latest: boolean;
}

/** Complete independent evidence used to evaluate PAdES Baseline B-LTA. */
export interface PAdESBaselineBLTAInput {
  readonly baseSignatures: readonly PAdESBaselineBLTASignatureInput[];
  readonly documentTimeStamps: readonly PAdESBaselineBLTADocumentTimeStampInput[];
  readonly documentRevisionCount: number;
}

/**
 * Evaluate B-LTA source-signature prerequisites and the ordered archive
 * timestamp chain. Unknown revocation is indeterminate for earlier timestamps;
 * the newest timestamp may await revocation evidence until the next renewal.
 */
export function evaluatePAdESBaselineBLTA(
  input: PAdESBaselineBLTAInput,
): PAdESProfileValidationResult {
  const diagnostics: PAdESDiagnostic[] = [];
  const fail = (code: string, message: string): void => {
    diagnostics.push(Object.freeze({ code, severity: "error", message }));
  };
  const uncertain = (code: string, message: string): void => {
    diagnostics.push(Object.freeze({ code, severity: "warning", message }));
  };

  if (input.baseSignatures.length === 0) {
    fail(
      "BLTA_BASE_SIGNATURES_MISSING",
      "B-LTA requires at least one original PAdES signature.",
    );
  }
  for (const signature of input.baseSignatures) {
    if (signature.profileId !== "B-LT") {
      fail(
        "BLTA_BASELINE_BLT_REQUIRED",
        'Original signature "' +
          signature.fieldName +
          '" is not established as PAdES B-LT.',
      );
    }
    if (signature.subFilter !== "ETSI.CAdES.detached") {
      fail(
        "BLTA_BASE_SIGNATURE_SUBFILTER_INVALID",
        'Original signature "' +
          signature.fieldName +
          '" must use the ETSI.CAdES.detached SubFilter for PAdES B-LTA.',
      );
    }
    if (signature.status === "invalid") {
      fail(
        "BLTA_BASE_SIGNATURE_INVALID",
        'Original signature "' +
          signature.fieldName +
          '" failed B-LT verification.',
      );
    } else if (signature.status !== "valid") {
      uncertain(
        "BLTA_BASE_SIGNATURE_INDETERMINATE",
        'Original signature "' +
          signature.fieldName +
          '" is not fully established as valid B-LT.',
      );
    }
  }

  if (input.documentTimeStamps.length === 0) {
    fail(
      "BLTA_DOCUMENT_TIMESTAMP_REQUIRED",
      "PAdES B-LTA requires at least one PDF document timestamp.",
    );
  }

  let previousRevision = 0;
  let previousGenerationTime: number | undefined;
  for (let index = 0; index < input.documentTimeStamps.length; index += 1) {
    const timestamp = input.documentTimeStamps[index]!;
    const prefix = 'Document timestamp "' + timestamp.fieldName + '" ';
    if (
      !Number.isSafeInteger(timestamp.revision) ||
      timestamp.revision <= previousRevision ||
      timestamp.revision > input.documentRevisionCount
    ) {
      fail(
        "BLTA_REVISION_SEQUENCE_INVALID",
        prefix +
          "must be associated with a strictly increasing, recognized PDF revision.",
      );
    }
    previousRevision = timestamp.revision;

    if (
      !timestamp.generationTime ||
      !(timestamp.generationTime instanceof Date) ||
      !Number.isFinite(timestamp.generationTime.getTime())
    ) {
      fail(
        "BLTA_GENERATION_TIME_MISSING",
        prefix + "has no valid RFC 3161 generation time.",
      );
    } else {
      const generationTime = timestamp.generationTime.getTime();
      if (
        previousGenerationTime !== undefined &&
        generationTime < previousGenerationTime
      ) {
        fail(
          "BLTA_GENERATION_TIME_ORDER_INVALID",
          "RFC 3161 generation times must not move backwards as archival revisions advance.",
        );
      }
      previousGenerationTime = generationTime;
    }

    if (timestamp.status === "invalid") {
      fail(
        "BLTA_DOCUMENT_TIMESTAMP_INVALID",
        prefix +
          "failed imprint, token signature, certificate, or trust-path validation.",
      );
    } else if (timestamp.status !== "valid") {
      uncertain(
        "BLTA_DOCUMENT_TIMESTAMP_INDETERMINATE",
        prefix +
          "could not be fully validated under the configured TSA policy.",
      );
    }

    if (
      !timestamp.latest &&
      timestamp.status === "valid" &&
      !timestamp.validationMaterialEmbedded
    ) {
      fail(
        "BLTA_PRIOR_TIMESTAMP_CHAIN_NOT_EMBEDDED",
        prefix +
          "does not embed every non-leaf certificate required by its validated TSA path.",
      );
    }
    if (
      !timestamp.latest &&
      timestamp.status === "valid" &&
      !timestamp.revocationEvidenceEmbedded
    ) {
      fail(
        "BLTA_PRIOR_TIMESTAMP_REVOCATION_EVIDENCE_NOT_EMBEDDED",
        prefix +
          "does not have OCSP or CRL evidence embedded in its applicable DSS.",
      );
    }

    if (timestamp.latest) {
      if (timestamp.revocationStatus === "revoked") {
        fail(
          "BLTA_LATEST_TIMESTAMP_REVOKED",
          prefix + "TSA certificate is reported revoked at its trusted time.",
        );
      }
    } else if (timestamp.revocationStatus === "revoked") {
      fail(
        "BLTA_PRIOR_TIMESTAMP_REVOKED",
        prefix + "TSA certificate is reported revoked at its trusted time.",
      );
    } else if (timestamp.revocationStatus !== "good") {
      uncertain(
        "BLTA_PRIOR_TIMESTAMP_REVOCATION_NOT_GOOD",
        prefix + "does not have a good archived revocation conclusion.",
      );
    }

    if (timestamp.latest !== (index === input.documentTimeStamps.length - 1)) {
      fail(
        "BLTA_LATEST_TIMESTAMP_MARKER_INVALID",
        "Exactly the final timestamp in revision order must be marked as the latest timestamp.",
      );
    }
  }

  const status = diagnostics.some((item) => item.severity === "error")
    ? "non-conformant"
    : diagnostics.length > 0
      ? "indeterminate"
      : "conformant";
  return Object.freeze({
    status,
    profileId: "B-LTA",
    diagnostics: Object.freeze(diagnostics),
  });
}
