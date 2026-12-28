import { validatePadesCmsStructure } from "../cms/validate.js";
import type { CmsSignedData } from "../cms/types.js";
import type { PAdESProfileValidationResult } from "../validation/types.js";

/** Required PDF signature SubFilter for detached PAdES CMS SignedData. */
export const PADES_CADES_DETACHED_SUBFILTER = "ETSI.CAdES.detached";

/** Independent checks consumed by the canonical B-B conformance evaluator. */
export interface PAdESBaselineBBInput {
  readonly subFilter: string;
  readonly signedData: CmsSignedData;
  readonly certificateBindingValid?: boolean;
  readonly certificateKeyMatch?: boolean;
  readonly algorithmAllowed?: boolean;
  readonly messageDigestValid?: boolean;
}

/**
 * Shared, fail-closed PAdES Baseline B-B structural/conformance evaluation.
 * Signing preflight and verification must use this same evaluator.
 */
export function evaluatePAdESBaselineBB(
  input: PAdESBaselineBBInput,
): PAdESProfileValidationResult {
  const diagnostics: { code: string; severity: "error"; message: string }[] =
    [];
  const cms = validatePadesCmsStructure(input.signedData);
  for (const diagnostic of cms.diagnostics) {
    diagnostics.push({
      code: diagnostic.code,
      severity: "error",
      message: diagnostic.message,
    });
  }
  if (input.subFilter !== PADES_CADES_DETACHED_SUBFILTER) {
    diagnostics.push({
      code: "PADES_BB_SUBFILTER",
      severity: "error",
      message:
        "PAdES Baseline B-B requires the ETSI.CAdES.detached PDF signature SubFilter.",
    });
  }

  const requiredChecks: readonly {
    readonly value: boolean | undefined;
    readonly code: string;
    readonly message: string;
  }[] = [
    {
      value: input.certificateBindingValid,
      code: "PADES_BB_CERTIFICATE_BINDING",
      message:
        "CMS SignerInfo and signingCertificateV2 must identify the same embedded signer certificate.",
    },
    {
      value: input.certificateKeyMatch,
      code: "PADES_BB_CERTIFICATE_KEY",
      message:
        "The signer's certificate public key must match the selected signing key.",
    },
    {
      value: input.algorithmAllowed,
      code: "PADES_BB_ALGORITHM",
      message:
        "The exact signature algorithm and parameters must be permitted by the Majik and ETSI policy gates.",
    },
    {
      value: input.messageDigestValid,
      code: "PADES_BB_MESSAGE_DIGEST",
      message:
        "The signed messageDigest attribute must match the digest of the PDF ByteRange.",
    },
  ];

  let indeterminate = false;
  for (const check of requiredChecks) {
    if (check.value === false) {
      diagnostics.push({
        code: check.code,
        severity: "error",
        message: check.message,
      });
    } else if (check.value === undefined) {
      indeterminate = true;
    }
  }

  const invalid = diagnostics.length > 0;
  return Object.freeze({
    status: invalid
      ? "non-conformant"
      : indeterminate
        ? "indeterminate"
        : "conformant",
    profileId: "B-B",
    diagnostics: Object.freeze(diagnostics.map((item) => Object.freeze(item))),
  });
}
