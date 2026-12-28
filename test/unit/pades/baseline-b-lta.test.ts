import { describe, expect, it } from "vitest";
import {
  evaluatePAdESBaselineBLTA,
  type PAdESBaselineBLTAInput,
} from "../../../src/core/pades/baseline-b-lta.js";

const validInput: PAdESBaselineBLTAInput = Object.freeze({
  baseSignatures: Object.freeze([
    Object.freeze({
      fieldName: "Signature1",
      profileId: "B-LT",
      subFilter: "ETSI.CAdES.detached",
      status: "valid",
    }),
  ]),
  documentTimeStamps: Object.freeze([
    Object.freeze({
      fieldName: "DocTimeStamp1",
      revision: 4,
      generationTime: new Date("2026-12-28T12:00:00.000Z"),
      status: "valid",
      revocationStatus: "good",
      validationMaterialEmbedded: true,
      revocationEvidenceEmbedded: true,
      latest: false,
    }),
    Object.freeze({
      fieldName: "DocTimeStamp2",
      revision: 6,
      generationTime: new Date("2026-12-28T13:00:00.000Z"),
      status: "valid",
      revocationStatus: "not-evaluated",
      validationMaterialEmbedded: true,
      revocationEvidenceEmbedded: false,
      latest: true,
    }),
  ]),
  documentRevisionCount: 6,
});

describe("PAdES Baseline B-LTA profile evaluation", () => {
  it("conforms when B-LT and the ordered document timestamp chain are valid", () => {
    const result = evaluatePAdESBaselineBLTA(validInput);
    expect(result.status).toBe("conformant");
    expect(result.profileId).toBe("B-LTA");
    expect(result.diagnostics).toHaveLength(0);
  });

  it("keeps an earlier timestamp with unknown revocation indeterminate", () => {
    const result = evaluatePAdESBaselineBLTA({
      ...validInput,
      documentTimeStamps: [
        { ...validInput.documentTimeStamps[0]!, revocationStatus: "unknown" },
        validInput.documentTimeStamps[1]!,
      ],
    });
    expect(result.status).toBe("indeterminate");
    expect(result.diagnostics.some((item) =>
      item.code === "BLTA_PRIOR_TIMESTAMP_REVOCATION_NOT_GOOD",
    )).toBe(true);
  });

  it("rejects an earlier timestamp when its revocation evidence is not persisted in DSS", () => {
    const result = evaluatePAdESBaselineBLTA({
      ...validInput,
      documentTimeStamps: [
        { ...validInput.documentTimeStamps[0]!, revocationEvidenceEmbedded: false },
        validInput.documentTimeStamps[1]!,
      ],
    });
    expect(result.status).toBe("non-conformant");
    expect(result.diagnostics.some((item) =>
      item.code === "BLTA_PRIOR_TIMESTAMP_REVOCATION_EVIDENCE_NOT_EMBEDDED",
    )).toBe(true);
  });

  it("rejects an earlier timestamp when a required TSA path certificate is not persisted in DSS", () => {
    const result = evaluatePAdESBaselineBLTA({
      ...validInput,
      documentTimeStamps: [
        { ...validInput.documentTimeStamps[0]!, validationMaterialEmbedded: false },
        validInput.documentTimeStamps[1]!,
      ],
    });
    expect(result.status).toBe("non-conformant");
    expect(result.diagnostics.some((item) =>
      item.code === "BLTA_PRIOR_TIMESTAMP_CHAIN_NOT_EMBEDDED",
    )).toBe(true);
  });

  it("rejects non-monotonic PDF revisions and generation times", () => {
    const result = evaluatePAdESBaselineBLTA({
      ...validInput,
      documentTimeStamps: [
        validInput.documentTimeStamps[0]!,
        {
          ...validInput.documentTimeStamps[1]!,
          revision: 3,
          generationTime: new Date("2026-12-28T11:00:00.000Z"),
        },
      ],
    });
    expect(result.status).toBe("non-conformant");
    expect(result.diagnostics.some((item) =>
      item.code === "BLTA_REVISION_SEQUENCE_INVALID",
    )).toBe(true);
    expect(result.diagnostics.some((item) =>
      item.code === "BLTA_GENERATION_TIME_ORDER_INVALID",
    )).toBe(true);
  });

  it("requires an original B-LT signature to use the ETSI.CAdES.detached SubFilter", () => {
    const result = evaluatePAdESBaselineBLTA({
      ...validInput,
      baseSignatures: [{
        fieldName: "Signature1",
        profileId: "B-LT",
        subFilter: "adbe.pkcs7.detached",
        status: "valid",
      }],
    });
    expect(result.status).toBe("non-conformant");
    expect(result.diagnostics.some((item) =>
      item.code === "BLTA_BASE_SIGNATURE_SUBFILTER_INVALID",
    )).toBe(true);
  });

  it("requires a B-LT base rather than only a B-T signature", () => {
    const result = evaluatePAdESBaselineBLTA({
      ...validInput,
      baseSignatures: [{
        fieldName: "Signature1",
        profileId: "B-T",
        subFilter: "ETSI.CAdES.detached",
        status: "valid",
      }],
    });
    expect(result.status).toBe("non-conformant");
    expect(result.diagnostics.some((item) =>
      item.code === "BLTA_BASELINE_BLT_REQUIRED",
    )).toBe(true);
  });

  it("requires at least one document timestamp", () => {
    const result = evaluatePAdESBaselineBLTA({
      ...validInput,
      documentTimeStamps: [],
    });
    expect(result.status).toBe("non-conformant");
    expect(result.diagnostics.some((item) =>
      item.code === "BLTA_DOCUMENT_TIMESTAMP_REQUIRED",
    )).toBe(true);
  });
});
