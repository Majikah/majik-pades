import { createHash } from "node:crypto";
import { equalBytes } from "../utils/bytes.js";
import type { CertificateProvider } from "../certificate/certificate-provider.js";
import type {
  PAdESValidationMaterial,
  PAdESValidationMaterialProvider,
  PAdESValidationTargetRole,
} from "../certificate/validation-material-provider.js";
import type {
  TrustProvider,
  TrustValidationResult,
} from "../certificate/trust-provider.js";
import type { SignatureProvider } from "../crypto/signer-provider.js";
import type { PdfBackend } from "../pdf/pdf-backend.js";
import type {
  PdfDssValidationData,
  PdfSignatureSnapshot,
} from "../pdf/types.js";
import { DEFAULT_ASN1_LIMITS } from "../asn1/limits.js";
import { strictAsn1Codec } from "../asn1/strict-codec.js";
import { decodeCmsSignedData, getDerElementLength } from "../cms/codec.js";
import { readSigningCertificateV2Hash } from "../cms/attributes.js";
import { CMS_OIDS } from "../cms/types.js";
import { parseTimeStampInfo } from "../timestamp/rfc3161.js";
import {
  evaluatePAdESBaselineBLT,
  type PAdESRevocationStatus,
} from "./baseline-blt.js";
import type {
  VerificationStatus,
  PAdESDiagnostic,
} from "../validation/types.js";
import type {
  PAdESVerifyOptions,
  PAdESVerificationReport,
} from "../../protocol/v1/types.js";

const PROFILE_EDITION = "ETSI EN 319 142-1 V1.3.1 (2026-11)";
const MAX_VALIDATION_ITEM_BYTES = 16 * 1024 * 1024;
const MAX_VALIDATION_TOTAL_BYTES = 64 * 1024 * 1024;

interface PAdESBaselineVerifier {
  verify(
    document: Uint8Array,
    options?: PAdESVerifyOptions,
  ): Promise<readonly PAdESVerificationReport[]>;
}

/** Trust and cryptographic inputs required to validate a B-LT document. */
export interface PAdESLongTermTrustOptions extends PAdESVerifyOptions {
  readonly signatureProviders: readonly SignatureProvider[];
  readonly timestampSignatureProviders: readonly SignatureProvider[];
  readonly trustProvider: TrustProvider;
  readonly trustAnchors: readonly Uint8Array[];
  readonly timestampTrustProvider: TrustProvider;
  readonly timestampTrustAnchors: readonly Uint8Array[];
  readonly intermediates?: readonly Uint8Array[];
  readonly timestampIntermediates?: readonly Uint8Array[];
}

/** Complete options for acquiring and embedding B-LT material. */
export interface PAdESLongTermValidationOptions extends PAdESLongTermTrustOptions {
  readonly validationMaterialProvider: PAdESValidationMaterialProvider;
}

/** Per-signature summary returned after validation data is embedded. */
export interface PAdESLongTermSignatureResult {
  readonly fieldName: string;
  readonly certificateCount: number;
  readonly ocspResponseCount: number;
  readonly crlCount: number;
}

/** Result of a B-LT augmentation. */
export interface PAdESLongTermValidationResult {
  readonly document: Uint8Array;
  readonly profile: "B-LT";
  readonly signatures: readonly PAdESLongTermSignatureResult[];
}

interface TimestampTarget {
  readonly certificate: Uint8Array;
  readonly validationTime: Date;
}

interface SignatureTargets {
  readonly signerCertificate: Uint8Array;
  readonly signerValidationTime: Date;
  readonly timestampAuthorities: readonly TimestampTarget[];
}

interface TargetValidation {
  readonly targetCertificate: Uint8Array;
  readonly material: PAdESValidationMaterial;
  readonly result: TrustValidationResult;
}

interface SignatureValidation {
  readonly signer: TargetValidation;
  readonly timestampAuthorities: readonly TargetValidation[];
}

/**
 * PAdES B-LT augmentation and verification.
 *
 * Certificate discovery and network acquisition are injected. The supplied
 * TrustProviders must validate the complete path, OCSP responder authorization,
 * evidence freshness/scope, and revocation result. This class never trusts
 * embedded certificates or validation bytes by themselves.
 */
export class PAdESLongTermValidationService {
  readonly #pdf: PdfBackend;
  readonly #certificates: CertificateProvider;
  readonly #baseline: PAdESBaselineVerifier;

  /**
   * Create the B-LT service with explicit PDF, certificate, and baseline-verification dependencies.
   * @param pdf Incremental PDF backend used to read and update DSS data.
   * @param certificates Certificate parser and metadata provider.
   * @param baseline Baseline verifier used to check the source signature before augmentation.
   */
  constructor(
    pdf: PdfBackend,
    certificates: CertificateProvider,
    baseline: PAdESBaselineVerifier,
  ) {
    this.#pdf = pdf;
    this.#certificates = certificates;
    this.#baseline = baseline;
    Object.freeze(this);
  }

  /**
   * Acquire signer/TSA path material, validate it at trusted time, and append
   * DSS data in a later incremental revision. B-B-only input is rejected.
   */
  async augment(
    document: Uint8Array,
    options: PAdESLongTermValidationOptions,
  ): Promise<PAdESLongTermValidationResult> {
    validateLongTermOptions(options);
    if (
      typeof this.#pdf.appendDssValidationData !== "function" ||
      typeof this.#pdf.readDssValidationData !== "function"
    ) {
      throw new TypeError(
        "The configured PdfBackend does not support incremental DSS read/write.",
      );
    }

    const snapshot = await this.#pdf.inspect(document);
    if (snapshot.signatures.length === 0) {
      throw new TypeError(
        "PAdES B-LT requires at least one existing signed PDF revision.",
      );
    }
    const prepared: {
      readonly signature: PdfSignatureSnapshot;
      readonly signer: TargetValidation;
      readonly timestampAuthorities: readonly TargetValidation[];
    }[] = [];
    const acquiredCertificates: Uint8Array[] = [];

    // The generation time is parsed from the token to schedule PKI lookup. The
    // baseline verifier below validates the token signature and trust before any
    // DSS revision is written.
    for (const signature of snapshot.signatures) {
      const targets = this.#extractTargets(signature);
      const signer = await this.#acquireAndValidate(
        signature,
        "signer",
        targets.signerCertificate,
        targets.signerValidationTime,
        options,
      );
      const timestampAuthorities: TargetValidation[] = [];
      for (const target of targets.timestampAuthorities) {
        timestampAuthorities.push(
          await this.#acquireAndValidate(
            signature,
            "timestamp-authority",
            target.certificate,
            target.validationTime,
            options,
          ),
        );
      }
      const validation = Object.freeze({
        signature,
        signer,
        timestampAuthorities: Object.freeze(timestampAuthorities),
      });
      prepared.push(validation);
      acquiredCertificates.push(
        ...combineValidationResults(signer, timestampAuthorities).certificates,
      );
    }

    const baselineOptions: PAdESVerifyOptions = {
      trustProvider: options.trustProvider,
      trustAnchors: options.trustAnchors,
      intermediates: mergeBytes(
        options.intermediates ?? [],
        acquiredCertificates,
      ),
      signatureProviders: options.signatureProviders,
      timestampSignatureProviders: options.timestampSignatureProviders,
      timestampTrustProvider: options.timestampTrustProvider,
      timestampTrustAnchors: options.timestampTrustAnchors,
      timestampIntermediates: mergeBytes(
        options.timestampIntermediates ?? [],
        acquiredCertificates,
      ),
      ...(options.validationTime === undefined ? {} : { validationTime: options.validationTime }),
      ...(options.additionalPermittedAlgorithms === undefined
        ? {}
        : { additionalPermittedAlgorithms: options.additionalPermittedAlgorithms }),
      ...(options.allowExperimentalAlgorithms === undefined
        ? {}
        : { allowExperimentalAlgorithms: options.allowExperimentalAlgorithms }),
    };
    const baseReports = await this.#baseline.verify(document, baselineOptions);
    const reportByField = indexReports(baseReports);
    for (const item of prepared) {
      assertValidBTBase(
        reportByField.get(item.signature.fieldName),
        item.signature.fieldName,
      );
    }

    let currentDocument: Uint8Array<ArrayBufferLike> = new Uint8Array(document);
    const summaries: PAdESLongTermSignatureResult[] = [];
    for (const item of prepared) {
      const added = combineValidationResults(
        item.signer,
        item.timestampAuthorities,
      );
      const data = mergeDssData(
        await this.#pdf.readDssValidationData(
          currentDocument,
          item.signature.fieldName,
        ),
        added,
      );
      if (data.ocspResponses.length + data.crls.length === 0) {
        throw new TypeError(
          'B-LT validation for "' +
            item.signature.fieldName +
            '" returned no OCSP response or CRL.',
        );
      }
      currentDocument = await this.#pdf.appendDssValidationData(
        currentDocument,
        item.signature.fieldName,
        data,
      );
      summaries.push(
        Object.freeze({
          fieldName: item.signature.fieldName,
          certificateCount: data.certificates.length,
          ocspResponseCount: data.ocspResponses.length,
          crlCount: data.crls.length,
        }),
      );
    }

    const reports = await this.verify(currentDocument, options);
    const failed = reports.filter((report) => report.overall !== "valid");
    if (failed.length > 0) {
      throw new TypeError(
        "B-LT DSS write-back verification did not establish a valid result for every signature: " +
          failed
            .map((report) => report.signatureFieldName ?? "unknown field")
            .join(", "),
      );
    }
    return Object.freeze({
      document: new Uint8Array(currentDocument),
      profile: "B-LT",
      signatures: Object.freeze(summaries),
    });
  }

  /** Verify B-T signatures and their embedded DSS chain/revocation evidence. */
  async verify(
    document: Uint8Array,
    options: PAdESLongTermTrustOptions,
  ): Promise<readonly PAdESVerificationReport[]> {
    validateTrustOptions(options);
    if (typeof this.#pdf.readDssValidationData !== "function") {
      throw new TypeError(
        "The configured PdfBackend does not support DSS inspection.",
      );
    }
    const snapshot = await this.#pdf.inspect(document);
    const dssByField = new Map<string, PdfDssValidationData>();
    const allDssCertificates: Uint8Array[] = [];
    for (const signature of snapshot.signatures) {
      const data = await this.#pdf.readDssValidationData(
        document,
        signature.fieldName,
      );
      dssByField.set(signature.fieldName, data);
      allDssCertificates.push(...data.certificates);
    }
    // B-LT verification is self-contained: only certificates embedded in DSS
    // plus the caller's trust anchors may build paths. No external intermediates
    // are forwarded to the baseline or revocation providers.
    const reportByField = new Map<string, PAdESVerificationReport>();
    const embeddedIntermediates = mergeBytes(allDssCertificates);
    // A document may contain signatures made at different trusted times. The
    // base verifier accepts one validationTime per call, so verify each B-T
    // signature with the genTime of its own already-parsed signature timestamp.
    for (const signature of snapshot.signatures) {
      const targets = this.#extractTargets(signature);
      const baselineOptions: PAdESVerifyOptions = {
        trustProvider: options.trustProvider,
        trustAnchors: options.trustAnchors,
        intermediates: embeddedIntermediates,
        validationTime: new Date(targets.signerValidationTime),
        signatureProviders: options.signatureProviders,
        additionalPermittedAlgorithms: options.additionalPermittedAlgorithms,
        allowExperimentalAlgorithms: options.allowExperimentalAlgorithms,
        timestampSignatureProviders: options.timestampSignatureProviders,
        timestampTrustProvider: options.timestampTrustProvider,
        timestampTrustAnchors: options.timestampTrustAnchors,
        timestampIntermediates: embeddedIntermediates,
      };
      const baseReports = await this.#baseline.verify(
        document,
        baselineOptions,
      );
      const baseReport = baseReports.find(
        (report) => report.signatureFieldName === signature.fieldName,
      );
      if (baseReport) reportByField.set(signature.fieldName, baseReport);
    }
    const reports: PAdESVerificationReport[] = [];

    for (const signature of snapshot.signatures) {
      const base = reportByField.get(signature.fieldName);
      const targets = this.#extractTargets(signature);
      const data = dssByField.get(signature.fieldName)!;
      validateMaterial(data);
      // The signer and TSA leaf certificates are already embedded in CMS and
      // the RFC 3161 token respectively; they need not be duplicated in DSS.
      const signerEmbedded = true;
      const timestampEmbedded = targets.timestampAuthorities.length > 0;
      const revocationEvidencePresent =
        data.ocspResponses.length + data.crls.length > 0;

      let signerResult: TrustValidationResult | undefined;
      const timestampResults: TrustValidationResult[] = [];
      if (signerEmbedded && revocationEvidencePresent) {
        try {
          signerResult = await options.trustProvider.validate({
            certificate: new Uint8Array(targets.signerCertificate),
            intermediates: mergeBytes(data.certificates),
            trustAnchors: options.trustAnchors,
            validationTime: new Date(targets.signerValidationTime),
            revocationEvidence: mergeBytes(data.ocspResponses, data.crls),
          });
        } catch {
          signerResult = indeterminateTrustResult(
            "BLT_SIGNER_TRUST_PROVIDER_UNAVAILABLE",
            "Signer trust or revocation provider failed during B-LT verification.",
          );
        }
      }
      if (timestampEmbedded && revocationEvidencePresent) {
        for (const target of targets.timestampAuthorities) {
          try {
            timestampResults.push(
              await options.timestampTrustProvider.validate({
                certificate: new Uint8Array(target.certificate),
                intermediates: mergeBytes(data.certificates),
                trustAnchors: options.timestampTrustAnchors,
                validationTime: new Date(target.validationTime),
                revocationEvidence: mergeBytes(data.ocspResponses, data.crls),
              }),
            );
          } catch {
            timestampResults.push(
              indeterminateTrustResult(
                "BLT_TSA_TRUST_PROVIDER_UNAVAILABLE",
                "Timestamp-authority trust or revocation provider failed during B-LT verification.",
              ),
            );
          }
        }
      }

      const signerChainEmbedded =
        signerResult === undefined ||
        isReturnedChainMaterialAvailable(
          signerResult,
          data.certificates,
          options.trustAnchors,
          targets.signerCertificate,
        );
      const timestampChainsEmbedded = timestampResults.every(
        (result, index) => {
          const target = targets.timestampAuthorities[index];
          return (
            target !== undefined &&
            isReturnedChainMaterialAvailable(
              result,
              data.certificates,
              options.timestampTrustAnchors,
              target.certificate,
            )
          );
        },
      );
      const signerPath =
        signerResult?.status === "valid" && !signerChainEmbedded
          ? "indeterminate"
          : (signerResult?.status ?? "indeterminate");
      const timestampPathFromProvider = combineStatus(
        timestampResults.map((item) => item.status),
      );
      const timestampPath =
        timestampPathFromProvider === "valid" && !timestampChainsEmbedded
          ? "indeterminate"
          : timestampPathFromProvider;
      const signerRevocation =
        signerResult?.revocationStatus ?? "not-evaluated";
      const timestampRevocation = combineRevocation(
        timestampResults.map(
          (item) => item.revocationStatus ?? "not-evaluated",
        ),
      );
      const evaluation = evaluatePAdESBaselineBLT({
        baseProfileId: base?.profileId,
        pdfIntegrity: base?.pdfIntegrity ?? "indeterminate",
        cryptographicSignature: base?.cryptographicSignature ?? "indeterminate",
        timestamp: base?.timestamp ?? "indeterminate",
        signerCertificatePath: signerPath,
        timestampAuthorityPath: timestampPath,
        signerRevocation,
        timestampAuthorityRevocation: timestampRevocation,
        dssPresent:
          data.certificates.length > 0 ||
          data.ocspResponses.length > 0 ||
          data.crls.length > 0,
        signerCertificateEmbedded: signerEmbedded,
        timestampCertificateEmbedded: timestampEmbedded,
        revocationEvidencePresent,
      });
      const certificatePath = combineStatus([signerPath, timestampPath]);
      const revocation = revocationToVerificationStatus(
        combineRevocation([signerRevocation, timestampRevocation]),
      );
      const profileConformance: VerificationStatus =
        evaluation.status === "conformant"
          ? "valid"
          : evaluation.status === "non-conformant"
            ? "invalid"
            : "indeterminate";
      const diagnostics: PAdESDiagnostic[] = [
        ...(base?.diagnostics ?? []),
        ...evaluation.diagnostics,
        ...(signerResult?.diagnostics ?? []).map((item) => ({
          code: item.code,
          severity: item.severity,
          message: item.message,
        })),
        ...timestampResults.flatMap((result) =>
          result.diagnostics.map((item) => ({
            code: item.code,
            severity: item.severity,
            message: item.message,
          })),
        ),
      ];
      const invalid =
        base?.pdfIntegrity === "invalid" ||
        base?.cryptographicSignature === "invalid" ||
        base?.timestamp === "invalid" ||
        profileConformance === "invalid" ||
        certificatePath === "invalid" ||
        revocation === "invalid";
      const valid =
        base?.pdfIntegrity === "valid" &&
        base?.cryptographicSignature === "valid" &&
        base?.timestamp === "valid" &&
        profileConformance === "valid" &&
        certificatePath === "valid" &&
        revocation === "valid";
      reports.push(
        Object.freeze({
          signatureFieldName: signature.fieldName,
          pdfIntegrity: base?.pdfIntegrity ?? "indeterminate",
          cryptographicSignature:
            base?.cryptographicSignature ?? "indeterminate",
          certificatePath,
          revocation,
          timestamp: base?.timestamp ?? "indeterminate",
          profileId: "B-LT",
          profileEdition: PROFILE_EDITION,
          profileConformance,
          documentModifications: base?.documentModifications ?? "indeterminate",
          overall: invalid ? "invalid" : valid ? "valid" : "indeterminate",
          ...(base?.signatureAlgorithm === undefined
            ? {}
            : { signatureAlgorithm: base.signatureAlgorithm }),
          ...(base?.digestAlgorithm === undefined
            ? {}
            : { digestAlgorithm: base.digestAlgorithm }),
          diagnostics: Object.freeze(
            diagnostics.map((item) => Object.freeze(item)),
          ),
        }),
      );
    }
    return Object.freeze(reports);
  }

  /**
   * Acquire and validate signer or TSA certificate evidence at the supplied trusted time.
   * @param signature PDF signature whose certificate path is being evaluated.
   * @param role Identifies whether the evidence is for the signer or timestamp authority.
   * @param targetCertificate DER-encoded target certificate.
   * @param validationTime Explicit trusted time for path and revocation checks.
   * @param options Validation-material and trust providers used for the operation.
   */
  async #acquireAndValidate(
    signature: PdfSignatureSnapshot,
    role: PAdESValidationTargetRole,
    targetCertificate: Uint8Array,
    validationTime: Date,
    options: PAdESLongTermValidationOptions,
  ): Promise<TargetValidation> {
    const metadata = await this.#certificates.inspect(targetCertificate);
    if (
      metadata.isCa === true ||
      !Number.isFinite(metadata.notBefore.getTime()) ||
      !Number.isFinite(metadata.notAfter.getTime()) ||
      validationTime.getTime() < metadata.notBefore.getTime() ||
      validationTime.getTime() > metadata.notAfter.getTime()
    ) {
      throw new TypeError(
        "B-LT target certificate is a CA or is not valid at its trusted validation time.",
      );
    }
    const material = options.validationMaterialProvider.acquire
      ? await options.validationMaterialProvider.acquire({
          signature,
          role,
          targetCertificate: new Uint8Array(targetCertificate),
          validationTime: new Date(validationTime),
        })
      : undefined;
    if (!material)
      throw new TypeError("Validation-material provider returned no material.");
    validateMaterial(material);
    if (material.ocspResponses.length + material.crls.length === 0) {
      throw new TypeError(
        "Validation-material provider must return OCSP or CRL evidence.",
      );
    }
    const timestampAuthority = role === "timestamp-authority";
    const provider = timestampAuthority
      ? options.timestampTrustProvider
      : options.trustProvider;
    const anchors = timestampAuthority
      ? options.timestampTrustAnchors
      : options.trustAnchors;
    const configuredIntermediates = timestampAuthority
      ? (options.timestampIntermediates ?? [])
      : (options.intermediates ?? []);
    const evidence = mergeBytes(material.ocspResponses, material.crls);
    const result = await provider.validate({
      certificate: new Uint8Array(targetCertificate),
      intermediates: mergeBytes(material.certificates, configuredIntermediates),
      trustAnchors: anchors,
      validationTime: new Date(validationTime),
      revocationEvidence: evidence,
    });
    if (
      result.status !== "valid" ||
      result.revocationStatus !== "good" ||
      result.chain.length === 0 ||
      !containsBytes(result.chain, targetCertificate)
    ) {
      throw new TypeError(
        "B-LT " +
          role +
          " validation must have a valid path and explicit good revocation status; " +
          "received path=" +
          result.status +
          ", revocation=" +
          (result.revocationStatus ?? "not-evaluated") +
          ".",
      );
    }
    const expandedMaterial = cloneMaterial({
      certificates: result.chain.filter(
        (certificate) => !equalBytes(certificate, targetCertificate),
      ),
      ocspResponses: material.ocspResponses,
      crls: material.crls,
    });
    return Object.freeze({
      targetCertificate: new Uint8Array(targetCertificate),
      material: expandedMaterial,
      result,
    });
  }

  #extractTargets(signature: PdfSignatureSnapshot): SignatureTargets {
    const derLength = getDerElementLength(signature.contents);
    const signedData = decodeCmsSignedData(
      signature.contents.subarray(0, derLength),
      strictAsn1Codec,
    );
    if (signedData.signerInfos.length !== 1) {
      throw new TypeError(
        "PAdES B-LT requires exactly one CMS SignerInfo per PDF signature.",
      );
    }
    const signer = signedData.signerInfos[0]!;
    const signerHash = readSigningCertificateV2Hash(
      signer.signedAttributes ?? [],
    );
    const signerCertificate = findCertificate(
      signedData.certificates ?? [],
      signerHash,
    );
    if (!signerCertificate) {
      throw new TypeError(
        "The signer certificate referenced by signingCertificateV2 is missing.",
      );
    }
    const timestampAttributes = (signer.unsignedAttributes ?? []).filter(
      (attribute) =>
        attribute.oid === CMS_OIDS.attributeSignatureTimeStampToken,
    );
    if (timestampAttributes.length === 0) {
      throw new TypeError(
        "PAdES B-LT requires a valid B-T signature timestamp.",
      );
    }

    const timestampAuthorities: TimestampTarget[] = [];
    for (const attribute of timestampAttributes) {
      if (attribute.values.length !== 1) {
        throw new TypeError(
          "Each signature-time-stamp attribute must contain exactly one token.",
        );
      }
      const tokenDer = strictAsn1Codec.encodeDer(attribute.values[0]!);
      const token = decodeCmsSignedData(tokenDer, strictAsn1Codec);
      if (token.signerInfos.length !== 1 || !token.encapContentInfo.content) {
        throw new TypeError(
          "Timestamp token must contain one TSA SignerInfo and encapsulated TSTInfo.",
        );
      }
      const timestampSigner = token.signerInfos[0]!;
      const timestampHash = readSigningCertificateV2Hash(
        timestampSigner.signedAttributes ?? [],
      );
      const timestampCertificate = findCertificate(
        token.certificates ?? [],
        timestampHash,
      );
      if (!timestampCertificate) {
        throw new TypeError(
          "Timestamp-authority certificate referenced by signingCertificateV2 is missing.",
        );
      }
      const info = parseTimeStampInfo(
        token.encapContentInfo.content,
        strictAsn1Codec,
      );
      timestampAuthorities.push(
        Object.freeze({
          certificate: timestampCertificate,
          validationTime: new Date(info.generationTime),
        }),
      );
    }
    timestampAuthorities.sort(
      (left, right) =>
        left.validationTime.getTime() - right.validationTime.getTime(),
    );
    const earliestTimestamp = timestampAuthorities[0]!;
    return Object.freeze({
      signerCertificate,
      signerValidationTime: new Date(earliestTimestamp.validationTime),
      timestampAuthorities: Object.freeze(timestampAuthorities),
    });
  }
}

function indeterminateTrustResult(
  code: string,
  message: string,
): TrustValidationResult {
  return Object.freeze({
    status: "indeterminate",
    chain: Object.freeze([]),
    revocationStatus: "indeterminate",
    diagnostics: Object.freeze([
      Object.freeze({
        code,
        severity: "warning" as const,
        message,
      }),
    ]),
  });
}

function isReturnedChainMaterialAvailable(
  result: TrustValidationResult,
  embeddedCertificates: readonly Uint8Array[],
  trustAnchors: readonly Uint8Array[],
  leafCertificate: Uint8Array,
): boolean {
  return (
    result.chain.length > 0 &&
    containsBytes(result.chain, leafCertificate) &&
    result.chain.every(
      (certificate) =>
        equalBytes(certificate, leafCertificate) ||
        containsBytes(embeddedCertificates, certificate) ||
        containsBytes(trustAnchors, certificate),
    )
  );
}

function validateLongTermOptions(
  options: PAdESLongTermValidationOptions,
): void {
  validateTrustOptions(options);
  if (
    !options.validationMaterialProvider ||
    typeof options.validationMaterialProvider.acquire !== "function"
  ) {
    throw new TypeError(
      "An explicit PAdESValidationMaterialProvider is required for B-LT augmentation.",
    );
  }
}

function validateTrustOptions(options: PAdESLongTermTrustOptions): void {
  if (
    !options ||
    !Array.isArray(options.signatureProviders) ||
    options.signatureProviders.length === 0 ||
    !Array.isArray(options.timestampSignatureProviders) ||
    options.timestampSignatureProviders.length === 0 ||
    !options.trustProvider ||
    !options.timestampTrustProvider ||
    !Array.isArray(options.trustAnchors) ||
    options.trustAnchors.length === 0 ||
    !Array.isArray(options.timestampTrustAnchors) ||
    options.timestampTrustAnchors.length === 0
  ) {
    throw new TypeError(
      "B-LT requires document/TSA signature verifiers, explicit trust providers, and explicit trust anchors.",
    );
  }
}

function validateMaterial(material: PAdESValidationMaterial): void {
  if (
    !material ||
    !Array.isArray(material.certificates) ||
    !Array.isArray(material.ocspResponses) ||
    !Array.isArray(material.crls)
  ) {
    throw new TypeError(
      "Validation-material provider must return certificate, OCSP, and CRL arrays.",
    );
  }
  let total = 0;
  const validateCollection = (
    name: string,
    values: readonly Uint8Array[],
  ): void => {
    for (const value of values) {
      if (
        !(value instanceof Uint8Array) ||
        value.length === 0 ||
        value.length > MAX_VALIDATION_ITEM_BYTES
      ) {
        throw new RangeError(
          "B-LT " +
            name +
            " must be non-empty DER bytes within the configured limit.",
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
          "B-LT " + name + " must be one well-formed DER value.",
          { cause: error },
        );
      }
      total += value.length;
      if (total > MAX_VALIDATION_TOTAL_BYTES) {
        throw new RangeError(
          "B-LT validation material exceeds the aggregate size limit.",
        );
      }
    }
  };
  validateCollection("certificate", material.certificates);
  validateCollection("OCSP response", material.ocspResponses);
  validateCollection("CRL", material.crls);
}

function cloneMaterial(
  material: PAdESValidationMaterial,
): PAdESValidationMaterial {
  return Object.freeze({
    certificates: Object.freeze(
      material.certificates.map((value) => new Uint8Array(value)),
    ),
    ocspResponses: Object.freeze(
      material.ocspResponses.map((value) => new Uint8Array(value)),
    ),
    crls: Object.freeze(material.crls.map((value) => new Uint8Array(value))),
  });
}

function combineValidationResults(
  signer: TargetValidation,
  timestampAuthorities: readonly TargetValidation[],
): PdfDssValidationData {
  const certificates: Uint8Array[] = [];
  const ocspResponses: Uint8Array[] = [];
  const crls: Uint8Array[] = [];
  const addCertificate = (value: Uint8Array): void => {
    if (!sameDigest(certificates, value))
      certificates.push(new Uint8Array(value));
  };
  const addEvidence = (value: Uint8Array, target: Uint8Array[]): void => {
    if (!sameDigest(target, value)) target.push(new Uint8Array(value));
  };
  for (const target of [signer, ...timestampAuthorities]) {
    for (const value of target.material.certificates) addCertificate(value);
    for (const value of target.material.ocspResponses)
      addEvidence(value, ocspResponses);
    for (const value of target.material.crls) addEvidence(value, crls);
  }
  return Object.freeze({
    certificates: Object.freeze(certificates),
    ocspResponses: Object.freeze(ocspResponses),
    crls: Object.freeze(crls),
  });
}

function mergeDssData(
  existing: PdfDssValidationData,
  added: PdfDssValidationData,
): PdfDssValidationData {
  return Object.freeze({
    certificates: Object.freeze(
      mergeBytes(existing.certificates, added.certificates),
    ),
    ocspResponses: Object.freeze(
      mergeBytes(existing.ocspResponses, added.ocspResponses),
    ),
    crls: Object.freeze(mergeBytes(existing.crls, added.crls)),
  });
}

function mergeBytes(
  ...collections: readonly (readonly Uint8Array[])[]
): Uint8Array[] {
  const result: Uint8Array[] = [];
  for (const collection of collections) {
    for (const value of collection) {
      if (!sameDigest(result, value)) result.push(new Uint8Array(value));
    }
  }
  return result;
}

function sameDigest(
  values: readonly Uint8Array[],
  candidate: Uint8Array,
): boolean {
  const digest = sha256(candidate);
  return values.some((value) => equalBytes(sha256(value), digest));
}

function containsBytes(
  values: readonly Uint8Array[],
  candidate: Uint8Array,
): boolean {
  return values.some((value) => equalBytes(value, candidate));
}

function findCertificate(
  values: readonly import("../asn1/types.js").Asn1Value[],
  expectedHash: Uint8Array,
): Uint8Array | undefined {
  const matches: Uint8Array[] = [];
  for (const value of values) {
    if (value.tagClass !== 0 || value.tagNumber !== 16 || !value.constructed)
      continue;
    const der = strictAsn1Codec.encodeDer(value);
    if (equalBytes(sha256(der), expectedHash)) matches.push(der);
  }
  if (matches.length > 1) {
    throw new TypeError(
      "A signingCertificateV2 reference matches multiple embedded certificates.",
    );
  }
  return matches[0] === undefined ? undefined : new Uint8Array(matches[0]);
}

function indexReports(
  reports: readonly PAdESVerificationReport[],
): Map<string, PAdESVerificationReport> {
  const result = new Map<string, PAdESVerificationReport>();
  for (const report of reports) {
    if (report.signatureFieldName)
      result.set(report.signatureFieldName, report);
  }
  return result;
}

function assertValidBTBase(
  report: PAdESVerificationReport | undefined,
  fieldName: string,
): asserts report is PAdESVerificationReport {
  if (
    !report ||
    report.profileId !== "B-T" ||
    report.pdfIntegrity !== "valid" ||
    report.cryptographicSignature !== "valid" ||
    report.timestamp !== "valid" ||
    report.profileConformance !== "valid"
  ) {
    throw new TypeError(
      'PAdES B-LT cannot augment "' +
        fieldName +
        '": a valid B-T signature, timestamp, and PDF integrity are required.',
    );
  }
}

function combineStatus(
  values: readonly VerificationStatus[],
): VerificationStatus {
  if (values.length === 0) return "indeterminate";
  if (values.includes("invalid")) return "invalid";
  if (values.every((value) => value === "valid")) return "valid";
  if (values.includes("unsupported")) return "unsupported";
  return "indeterminate";
}

function combineRevocation(
  values: readonly PAdESRevocationStatus[],
): PAdESRevocationStatus {
  if (values.length === 0) return "indeterminate";
  if (values.includes("revoked")) return "revoked";
  if (values.every((value) => value === "good")) return "good";
  if (values.includes("unknown")) return "unknown";
  if (values.includes("indeterminate")) return "indeterminate";
  if (values.includes("not-evaluated")) return "not-evaluated";
  return "indeterminate";
}

function revocationToVerificationStatus(
  status: PAdESRevocationStatus,
): VerificationStatus {
  if (status === "good") return "valid";
  if (status === "revoked") return "invalid";
  return "indeterminate";
}

function sha256(bytes: Uint8Array): Uint8Array {
  return new Uint8Array(createHash("sha256").update(bytes).digest());
}

