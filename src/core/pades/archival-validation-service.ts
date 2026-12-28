import type { PAdESValidationMaterial } from "../certificate/validation-material-provider.js";
import { equalBytes } from "../utils/bytes.js";
import type { TrustValidationResult } from "../certificate/trust-provider.js";
import type {
  PAdESLongTermTrustOptions,
  PAdESLongTermValidationOptions,
} from "./long-term-validation-service.js";
import { PAdESLongTermValidationService } from "./long-term-validation-service.js";
import type {
  PAdESDocumentTimeStampOptions,
  PAdESDocumentTimeStampVerifyOptions,
  PAdESDocumentTimeStampReport,
} from "./document-timestamp-service.js";
import { PAdESDocumentTimeStampService } from "./document-timestamp-service.js";
import type { PdfBackend } from "../pdf/pdf-backend.js";
import type { PdfDssValidationData } from "../pdf/types.js";
import type {
  PAdESDiagnostic,
  VerificationStatus,
} from "../validation/types.js";
import { evaluatePAdESBaselineBLTA } from "./baseline-b-lta.js";
import type { PAdESVerificationReport } from "../../protocol/v1/types.js";
import { DEFAULT_ASN1_LIMITS } from "../asn1/limits.js";
import { strictAsn1Codec } from "../asn1/strict-codec.js";

const MAX_VALIDATION_ITEM_BYTES = 16 * 1024 * 1024;
const MAX_VALIDATION_TOTAL_BYTES = 64 * 1024 * 1024;

/** Complete B-LTA augmentation inputs, including explicit PKI acquisition and TSA policy. */
export interface PAdESArchivalValidationOptions extends PAdESLongTermValidationOptions {
  readonly documentTimestamp: PAdESDocumentTimeStampOptions;
}

/** Explicit trust policy required to verify an existing B-LTA document. */
export interface PAdESArchivalVerifyOptions extends PAdESLongTermTrustOptions {
  readonly documentTimestamp: PAdESDocumentTimeStampVerifyOptions;
}

/** Combined B-LT signature and archival document-timestamp verification. */
export interface PAdESArchivalVerificationResult {
  readonly profile: "B-LTA";
  readonly status: VerificationStatus;
  readonly baseSignatures: readonly PAdESVerificationReport[];
  readonly documentTimeStamps: readonly PAdESDocumentTimeStampReport[];
  readonly diagnostics: readonly PAdESDiagnostic[];
}

/** Result of producing the first B-LTA archival timestamp. */
export interface PAdESArchivalValidationResult {
  readonly document: Uint8Array;
  readonly profile: "B-LTA";
  readonly fieldName: string;
  readonly revision: number;
  readonly verification: PAdESArchivalVerificationResult;
}

/**
 * Orchestrates PAdES B-LT evidence embedding, document timestamps, and renewal.
 *
 * Before each renewal timestamp, validation material for every earlier
 * document timestamp is acquired, validated, and appended to DSS. The new
 * timestamp then covers that DSS revision, preserving the previous archive
 * chain. The newest timestamp's own revocation evidence is carried forward
 * on the next renewal, when its TSA certificate and revocation objects exist.
 */
export class PAdESArchivalValidationService {
  readonly #pdf: PdfBackend;
  readonly #longTerm: PAdESLongTermValidationService;
  readonly #documentTimestamp: PAdESDocumentTimeStampService;

  /**
   * Create the archival workflow from the PDF, long-term validation, and timestamp services.
   * @param pdf Incremental PDF backend used to inspect and append revisions.
   * @param longTerm Service that acquires and embeds validated B-LT evidence.
   * @param documentTimestamp Service that creates and verifies RFC 3161 document timestamps.
   */
  constructor(
    pdf: PdfBackend,
    longTerm: PAdESLongTermValidationService,
    documentTimestamp: PAdESDocumentTimeStampService,
  ) {
    this.#pdf = pdf;
    this.#longTerm = longTerm;
    this.#documentTimestamp = documentTimestamp;
    Object.freeze(this);
  }

  /**
   * Upgrade a valid B-T document to B-LT, then append its first DocTimeStamp.
   * Use sealExistingBaselineBLT when the caller already has a verified B-LT PDF.
   */
  async archive(
    document: Uint8Array,
    options: PAdESArchivalValidationOptions,
  ): Promise<PAdESArchivalValidationResult> {
    const snapshot = await this.#pdf.inspect(document);
    if ((snapshot.documentTimeStamps ?? []).length > 0) {
      throw new TypeError(
        "The document already contains a DocTimeStamp; use renew() to extend its archival timestamp chain.",
      );
    }
    const longTerm = await this.#longTerm.augment(document, options);
    return this.#sealVerifiedBaselineBLT(longTerm.document, options);
  }

  /** Append the first DocTimeStamp to a document that already verifies as B-LT. */
  async sealExistingBaselineBLT(
    document: Uint8Array,
    options: PAdESArchivalValidationOptions,
  ): Promise<PAdESArchivalValidationResult> {
    const baseReports = await this.#longTerm.verify(document, options);
    assertValidBaselineBLT(baseReports);
    const snapshot = await this.#pdf.inspect(document);
    if ((snapshot.documentTimeStamps ?? []).length > 0) {
      throw new TypeError(
        "The document already contains a DocTimeStamp; use renew() to extend its archival timestamp chain.",
      );
    }
    return this.#sealVerifiedBaselineBLT(document, options);
  }

  /** Verify B-LT source signatures and the complete archival timestamp sequence. */
  async verify(
    document: Uint8Array,
    options: PAdESArchivalVerifyOptions,
  ): Promise<PAdESArchivalVerificationResult> {
    const baseSignatures = await this.#longTerm.verify(document, options);
    const documentTimeStamps = await this.#documentTimestamp.verify(
      document,
      options.documentTimestamp,
    );
    const snapshot = await this.#pdf.inspect(document);
    const ordered = [...documentTimeStamps].sort(
      (left, right) => left.revision - right.revision,
    );
    const evaluation = evaluatePAdESBaselineBLTA({
      baseSignatures: baseSignatures.map((item, index) => {
        const fieldName = item.signatureFieldName ?? "signature-" + (index + 1);
        const signature = snapshot.signatures.find(
          (candidate) => candidate.fieldName === fieldName,
        );
        return {
          fieldName,
          profileId: item.profileId ?? "",
          subFilter: signature?.subFilter ?? "unknown",
          status: item.overall,
        };
      }),
      documentTimeStamps: ordered.map((item, index) => ({
        fieldName: item.fieldName,
        revision: item.revision,
        ...(item.generationTime === undefined
          ? {}
          : { generationTime: item.generationTime }),
        status: item.status,
        revocationStatus: item.revocationStatus,
        validationMaterialEmbedded: item.validationMaterialEmbedded,
        revocationEvidenceEmbedded: item.revocationEvidenceEmbedded,
        latest: index === ordered.length - 1,
      })),
      documentRevisionCount: snapshot.revisionCount,
    });
    const status: VerificationStatus =
      evaluation.status === "conformant"
        ? "valid"
        : evaluation.status === "non-conformant"
          ? "invalid"
          : "indeterminate";
    return Object.freeze({
      profile: "B-LTA",
      status,
      baseSignatures: Object.freeze(baseSignatures),
      documentTimeStamps: Object.freeze(ordered),
      diagnostics: evaluation.diagnostics,
    });
  }

  /**
   * Validate the existing B-LTA chain, archive validation material for every
   * existing DocTimeStamp, then append the next timestamp as a new revision.
   */
  async renew(
    document: Uint8Array,
    options: PAdESArchivalValidationOptions,
  ): Promise<PAdESArchivalValidationResult> {
    const existing = await this.verify(document, options);
    if (existing.status !== "valid") {
      throw new TypeError(
        "B-LTA renewal requires a currently valid archival timestamp sequence.",
      );
    }
    const snapshot = await this.#pdf.inspect(document);
    const timestamps = [...(snapshot.documentTimeStamps ?? [])].sort(
      (left, right) => left.revision - right.revision,
    );
    if (timestamps.length === 0) {
      throw new TypeError(
        "B-LTA renewal requires at least one existing DocTimeStamp.",
      );
    }
    const appendDssValidationData = this.#pdf.appendDssValidationData;
    const readDssValidationData = this.#pdf.readDssValidationData;
    if (
      typeof appendDssValidationData !== "function" ||
      typeof readDssValidationData !== "function"
    ) {
      throw new TypeError(
        "The configured PdfBackend does not support incremental DSS renewal.",
      );
    }

    const reports = new Map(
      existing.documentTimeStamps.map((item) => [item.fieldName, item]),
    );
    let currentDocument: Uint8Array = new Uint8Array(document);
    for (const timestamp of timestamps) {
      const report = reports.get(timestamp.fieldName);
      if (
        !report ||
        report.status !== "valid" ||
        !report.tsaCertificate ||
        !report.generationTime
      ) {
        throw new TypeError(
          'Cannot renew: earlier document timestamp "' +
            timestamp.fieldName +
            '" is not fully trusted.',
        );
      }
      const material = await options.validationMaterialProvider.acquire({
        signature: timestamp,
        role: "document-timestamp-authority",
        targetCertificate: new Uint8Array(report.tsaCertificate),
        validationTime: new Date(report.generationTime),
      });
      validateValidationMaterial(material);
      const evidence = [...material.ocspResponses, ...material.crls];
      if (evidence.length === 0) {
        throw new TypeError(
          'Cannot renew: no OCSP or CRL evidence was supplied for "' +
            timestamp.fieldName +
            '".',
        );
      }
      const trust = await options.documentTimestamp.trustProvider.validate({
        certificate: new Uint8Array(report.tsaCertificate),
        intermediates: mergeUnique(material.certificates),
        trustAnchors: options.documentTimestamp.trustAnchors,
        validationTime: new Date(report.generationTime),
        revocationEvidence: Object.freeze(
          evidence.map((item) => new Uint8Array(item)),
        ),
      });
      assertGoodTimestampTrust(
        trust,
        report.tsaCertificate,
        timestamp.fieldName,
      );
      const data = Object.freeze({
        certificates: Object.freeze(
          mergeUnique(
            trust.chain.filter(
              (item) =>
                !equalBytes(item, report.tsaCertificate!) &&
                !options.documentTimestamp.trustAnchors.some((anchor) =>
                  equalBytes(anchor, item),
                ),
            ),
          ),
        ),
        ocspResponses: Object.freeze(mergeUnique(material.ocspResponses)),
        crls: Object.freeze(mergeUnique(material.crls)),
      });
      if (
        data.certificates.length +
          data.ocspResponses.length +
          data.crls.length ===
        0
      ) {
        throw new TypeError(
          'Cannot renew: no validation material was retained for "' +
            timestamp.fieldName +
            '".',
        );
      }
      const existingDss = await readDssValidationData.call(
        this.#pdf,
        currentDocument,
        timestamp.fieldName,
      );
      const merged = mergeDss(existingDss, data);
      currentDocument = await appendDssValidationData.call(
        this.#pdf,
        currentDocument,
        timestamp.fieldName,
        merged,
      );
    }

    const next = await this.#documentTimestamp.create(
      currentDocument,
      options.documentTimestamp,
    );
    const verification = await this.verify(next.document, options);
    if (verification.status !== "valid") {
      throw new TypeError(
        "The renewed B-LTA document did not pass complete archival-sequence verification.",
      );
    }
    return Object.freeze({
      document: new Uint8Array(next.document),
      profile: "B-LTA",
      fieldName: next.fieldName,
      revision: next.revision,
      verification,
    });
  }

  /**
   * Append the first document timestamp to an already verified B-LT document.
   * @param document PDF bytes whose B-LT validation has already succeeded.
   * @param options Timestamp, trust, and archival verification settings.
   */
  async #sealVerifiedBaselineBLT(
    document: Uint8Array,
    options: PAdESArchivalValidationOptions,
  ): Promise<PAdESArchivalValidationResult> {
    const timestamp = await this.#documentTimestamp.create(
      document,
      options.documentTimestamp,
    );
    const verification = await this.verify(timestamp.document, options);
    if (verification.status !== "valid") {
      throw new TypeError(
        "The initial B-LTA document did not pass complete archival-sequence verification.",
      );
    }
    return Object.freeze({
      document: new Uint8Array(timestamp.document),
      profile: "B-LTA",
      fieldName: timestamp.fieldName,
      revision: timestamp.revision,
      verification,
    });
  }
}

function assertValidBaselineBLT(
  reports: readonly import("../../protocol/v1/types.js").PAdESVerificationReport[],
): void {
  if (
    reports.length === 0 ||
    reports.some(
      (item) => item.profileId !== "B-LT" || item.overall !== "valid",
    )
  ) {
    throw new TypeError(
      "A valid B-LT result for every signer is required before the first B-LTA document timestamp.",
    );
  }
}

function assertGoodTimestampTrust(
  trust: TrustValidationResult,
  targetCertificate: Uint8Array,
  fieldName: string,
): void {
  if (
    trust.status !== "valid" ||
    trust.revocationStatus !== "good" ||
    trust.chain.length === 0 ||
    !trust.chain.some((item) => equalBytes(item, targetCertificate))
  ) {
    throw new TypeError(
      'B-LTA renewal requires a complete trusted path and good revocation result for "' +
        fieldName +
        '"; received path=' +
        trust.status +
        ", revocation=" +
        (trust.revocationStatus ?? "not-evaluated") +
        ".",
    );
  }
}

function validateValidationMaterial(material: PAdESValidationMaterial): void {
  if (
    !material ||
    !Array.isArray(material.certificates) ||
    !Array.isArray(material.ocspResponses) ||
    !Array.isArray(material.crls)
  ) {
    throw new TypeError(
      "Archival validation-material provider must return certificate, OCSP, and CRL arrays.",
    );
  }
  let total = 0;
  const validate = (kind: string, values: readonly Uint8Array[]): void => {
    for (const value of values) {
      if (
        !(value instanceof Uint8Array) ||
        value.length === 0 ||
        value.length > MAX_VALIDATION_ITEM_BYTES
      ) {
        throw new RangeError(
          "B-LTA " +
            kind +
            " must be non-empty DER within the configured size limit.",
        );
      }
      try {
        const decoded = strictAsn1Codec.decodeDer(value, DEFAULT_ASN1_LIMITS);
        if (
          decoded.tagClass !== 0 ||
          decoded.tagNumber !== 16 ||
          !decoded.constructed
        ) {
          throw new TypeError("Expected an ASN.1 SEQUENCE.");
        }
      } catch (error: unknown) {
        throw new TypeError(
          "B-LTA " + kind + " must be one well-formed DER SEQUENCE.",
          { cause: error },
        );
      }
      total += value.length;
      if (total > MAX_VALIDATION_TOTAL_BYTES) {
        throw new RangeError(
          "B-LTA validation material exceeds the aggregate size limit.",
        );
      }
    }
  };
  validate("certificate", material.certificates);
  validate("OCSP response", material.ocspResponses);
  validate("CRL", material.crls);
}

function mergeDss(
  left: PdfDssValidationData,
  right: PdfDssValidationData,
): PdfDssValidationData {
  return Object.freeze({
    certificates: Object.freeze(
      mergeUnique([...left.certificates, ...right.certificates]),
    ),
    ocspResponses: Object.freeze(
      mergeUnique([...left.ocspResponses, ...right.ocspResponses]),
    ),
    crls: Object.freeze(mergeUnique([...left.crls, ...right.crls])),
  });
}

function mergeUnique(values: readonly Uint8Array[]): Uint8Array[] {
  const result: Uint8Array[] = [];
  for (const value of values) {
    if (!result.some((item) => equalBytes(item, value))) {
      result.push(new Uint8Array(value));
    }
  }
  return result;
}

