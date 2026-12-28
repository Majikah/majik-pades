import { describe, expect, it } from "vitest";
import {
  evaluatePAdESBaselineBLT,
  type PAdESBaselineBLTInput,
} from "../../../src/core/pades/baseline-blt.js";

const validInput: PAdESBaselineBLTInput = Object.freeze({
  baseProfileId: "B-T",
  pdfIntegrity: "valid",
  cryptographicSignature: "valid",
  timestamp: "valid",
  signerCertificatePath: "valid",
  timestampAuthorityPath: "valid",
  signerRevocation: "good",
  timestampAuthorityRevocation: "good",
  dssPresent: true,
  signerCertificateEmbedded: true,
  timestampCertificateEmbedded: true,
  revocationEvidencePresent: true,
});

describe("PAdES Baseline B-LT profile evaluation", () => {
  it("conforms only when B-T, both paths, both revocation results, and DSS evidence are valid", () => {
    const result = evaluatePAdESBaselineBLT(validInput);
    expect(result.status).toBe("conformant");
    expect(result.profileId).toBe("B-LT");
    expect(result.diagnostics).toHaveLength(0);
  });

  it("rejects revoked status and missing validation material", () => {
    const result = evaluatePAdESBaselineBLT({
      ...validInput,
      signerRevocation: "revoked",
      revocationEvidencePresent: false,
    });
    expect(result.status).toBe("non-conformant");
    expect(result.diagnostics.some((item) => item.code === "BLT_SIGNER_REVOKED")).toBe(true);
    expect(result.diagnostics.some((item) => item.code === "BLT_REVOCATION_EVIDENCE_MISSING")).toBe(true);
  });

  it("keeps unknown revocation or indeterminate path results indeterminate", () => {
    const result = evaluatePAdESBaselineBLT({
      ...validInput,
      timestampAuthorityPath: "indeterminate",
      timestampAuthorityRevocation: "unknown",
    });
    expect(result.status).toBe("indeterminate");
    expect(result.diagnostics.every((item) => item.severity === "warning")).toBe(true);
  });

  it("does not promote B-B directly to B-LT", () => {
    const result = evaluatePAdESBaselineBLT({
      ...validInput,
      baseProfileId: "B-B",
    });
    expect(result.status).toBe("non-conformant");
    expect(result.diagnostics.some((item) => item.code === "BLT_REQUIRES_BT")).toBe(true);
  });
});
