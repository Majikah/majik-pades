import { createHash } from "node:crypto";
import type { CertificateProvider } from "../certificate/certificate-provider.js";
import type { TrustProvider } from "../certificate/trust-provider.js";
import type { SignatureProvider } from "../crypto/signer-provider.js";
import { copyAlgorithmIdentifier } from "../crypto/algorithm-identifiers.js";
import { DIGEST_ALGORITHM_REGISTRY } from "../crypto/digest-registry.js";
import type { PdfBackend } from "../pdf/pdf-backend.js";
import type { PdfDocumentSnapshot, PdfSignatureSnapshot } from "../pdf/types.js";
import { snapshotPreparedPdfSignature } from "../pdf/byte-range.js";
import { createPdfSignatureFieldOptions } from "../utils/constructors.js";
import { strictAsn1Codec } from "../asn1/strict-codec.js";
import { DEFAULT_ASN1_LIMITS } from "../asn1/limits.js";
import type {
  PdfDocumentTimeStampSnapshot,
  PdfDssValidationData,
  PreparedPdfDocumentTimeStamp,
} from "../pdf/types.js";
import { extractPdfSignedBytes } from "../pdf/byte-range.js";
import { equalBytes } from "../utils/bytes.js";
import { getDerElementLength } from "../cms/codec.js";
import type { TsaProvider } from "../timestamp/tsa-provider.js";
import type { TimestampOptions } from "../timestamp/types.js";
import {
  createTimeStampRequest,
  extractTimeStampToken,
} from "../timestamp/rfc3161.js";
import {
  validateTimeStampToken,
  type TimeStampTokenValidationResult,
} from "../timestamp/validator.js";
import type {
  PAdESDiagnostic,
  VerificationStatus,
} from "../validation/types.js";
import { SECURITY_LIMITS } from "../security/limits.js";

const DEFAULT_TIMESTAMP_CAPACITY = 64 * 1024;
const MAX_TIMESTAMP_CAPACITY = 16 * 1024 * 1024;

/** Explicit TSA transport, signature, and trust requirements for a PDF document timestamp. */
export interface PAdESDocumentTimeStampOptions extends TimestampOptions {
  readonly tsaProvider: TsaProvider;
  readonly signatureProviders: readonly SignatureProvider[];
  readonly trustProvider: TrustProvider;
  readonly trustAnchors: readonly Uint8Array[];
  readonly intermediates?: readonly Uint8Array[];
  /** Optional explicit field name; otherwise a unique DocTimeStampN name is generated. */
  readonly fieldName?: string;
  /** RFC 3161 digest OID; defaults to SHA-256. */
  readonly digestAlgorithmOid?: string;
  /** Reserved PDF Contents capacity in octets; defaults to 64 KiB. */
  readonly contentsCapacity?: number;
}

/** Explicit signature and trust policy used to verify embedded PDF document timestamps. */
export interface PAdESDocumentTimeStampVerifyOptions {
  readonly signatureProviders: readonly SignatureProvider[];
  readonly trustProvider: TrustProvider;
  readonly trustAnchors: readonly Uint8Array[];
  readonly intermediates?: readonly Uint8Array[];
}

/** Validation result for one PDF /DocTimeStamp dictionary. */
export interface PAdESDocumentTimeStampReport {
  readonly fieldName: string;
  readonly revision: number;
  readonly status: VerificationStatus;
  readonly generationTime?: Date;
  readonly tsaCertificate?: Uint8Array;
  readonly revocationStatus: NonNullable<
    TimeStampTokenValidationResult["revocationStatus"]
  >;
  /** Whether every non-leaf TSA path certificate returned by the TrustProvider is persisted in DSS. */
  readonly validationMaterialEmbedded: boolean;
  /** Whether OCSP or CRL evidence is persisted in this timestamp's applicable DSS view. */
  readonly revocationEvidenceEmbedded: boolean;
  readonly diagnostics: readonly PAdESDiagnostic[];
}

/** Result of appending one RFC 3161 document timestamp revision. */
export interface PAdESDocumentTimeStampResult {
  readonly document: Uint8Array;
  readonly fieldName: string;
  readonly revision: number;
  readonly validation: PAdESDocumentTimeStampReport;
}

/**
 * Creates and verifies PDF document timestamps (DTS).
 *
 * The RFC 3161 messageImprint covers the complete PDF revision containing the
 * /DocTimeStamp dictionary, except for the hexadecimal Contents token itself.
 * The token is not a CMS signature-time-stamp attribute over SignerInfo.signature.
 */
export class PAdESDocumentTimeStampService {
  readonly #pdf: TimestampPdfBackend;
  readonly #certificates: CertificateProvider;

  constructor(pdf: PdfBackend, certificates: CertificateProvider) {
    this.#pdf = snapshotTimestampPdfBackend(pdf);
    this.#certificates = snapshotTimestampCertificateProvider(certificates);
    Object.freeze(this);
  }

  /** Append one invisible /DocTimeStamp dictionary and validate the saved token. */
  async create(
    rawDocument: Uint8Array,
    rawOptions: PAdESDocumentTimeStampOptions,
  ): Promise<PAdESDocumentTimeStampResult> {
    assertTimestampDocument(rawDocument);
    const document = new Uint8Array(rawDocument);
    const options = snapshotCreateOptions(rawOptions);
    validateCreateOptions(options);
    const prepareDocumentTimeStamp = this.#pdf.prepareDocumentTimeStamp;
    const embedDocumentTimeStamp = this.#pdf.embedDocumentTimeStamp;
    if (
      typeof prepareDocumentTimeStamp !== "function" ||
      typeof embedDocumentTimeStamp !== "function"
    ) {
      throw new TypeError(
        "The configured PdfBackend does not support incremental /DocTimeStamp creation.",
      );
    }

    const snapshot = await this.#pdf.inspect(document);
    const fieldName = createUniqueFieldName(snapshot, options.fieldName);
    const prepared = await prepareDocumentTimeStamp.call(
      this.#pdf,
      document,
      fieldName,
      options.contentsCapacity ?? DEFAULT_TIMESTAMP_CAPACITY,
    );
    const signedBytes = preparedDocumentTimeStampInput(prepared);
    const digestAlgorithmOid = selectDigestAlgorithm(options);
    const timeoutMs = options.timeoutMs;
    const maxAttempts = options.maxAttempts ?? 1;
    let responseDer: Uint8Array | undefined;
    let request: ReturnType<typeof createTimeStampRequest> | undefined;

    for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
      request = createTimeStampRequest({
        digestAlgorithmOid,
        messageImprint: digestBytes(digestAlgorithmOid, signedBytes),
        ...(options.policyOid === undefined
          ? {}
          : { policyOid: options.policyOid }),
        ...(attempt === 1 && options.nonce !== undefined
          ? { nonce: options.nonce }
          : {}),
      });
      try {
        responseDer = await requestWithTimeout(
          options.tsaProvider,
          request.der,
          timeoutMs,
        );
        break;
      } catch (error: unknown) {
        if (attempt === maxAttempts) {
          throw new TypeError(
            "RFC 3161 document timestamp transport failed after " +
              attempt +
              " attempt(s): " +
              errorMessage(error),
          );
        }
      }
    }
    if (!responseDer || !request) {
      throw new TypeError(
        "The RFC 3161 TSA did not return a document timestamp response.",
      );
    }

    // Only transport failures are retried. A rejected or malformed TSA response
    // is protocol evidence and must not be silently retried with different bytes.
    const token = extractTimeStampToken(responseDer);
    const validation = await validateTimeStampToken(token, signedBytes, {
      signatureProviders: options.signatureProviders,
      certificateProvider: this.#certificates,
      trustProvider: options.trustProvider,
      trustAnchors: options.trustAnchors,
      ...(options.intermediates === undefined
        ? {}
        : { intermediates: options.intermediates }),
      expectedRequest: request,
      messageImprintTarget: signedBytes,
    });
    if (validation.status !== "valid") {
      throw new TypeError(
        "RFC 3161 document timestamp failed imprint, token-signature, TSA certificate, or trust validation: " +
          validation.diagnostics
            .map((item) => item.code + ": " + item.message)
            .join("; "),
      );
    }

    const updated = await embedDocumentTimeStamp.call(
      this.#pdf,
      prepared,
      token,
    );
    const reports = await this.verify(updated, options);
    const savedReport = reports.find((item) => item.fieldName === fieldName);
    if (!savedReport || savedReport.status !== "valid") {
      throw new TypeError(
        "The saved /DocTimeStamp could not be re-read and independently validated from the resulting PDF revision.",
      );
    }
    return Object.freeze({
      document: new Uint8Array(updated),
      fieldName,
      revision: prepared.revision,
      validation: savedReport,
    });
  }

  /** Verify every recognized /DocTimeStamp against its own revision ByteRange. */
  async verify(
    rawDocument: Uint8Array,
    rawOptions: PAdESDocumentTimeStampVerifyOptions,
  ): Promise<readonly PAdESDocumentTimeStampReport[]> {
    assertTimestampDocument(rawDocument);
    const document = new Uint8Array(rawDocument);
    const options = snapshotVerifyOptions(rawOptions);
    const snapshot = await this.#pdf.inspect(document);
    const timestamps = snapshot.documentTimeStamps ?? [];
    if (timestamps.length > SECURITY_LIMITS.maxPdfSignatures) {
      throw new RangeError("PDF document timestamp count exceeds the package signature ceiling.");
    }
    const reports: PAdESDocumentTimeStampReport[] = [];
    for (const timestamp of timestamps) {
      reports.push(await this.#verifyOne(document, timestamp, options));
    }
    return Object.freeze(reports);
  }

  async #verifyOne(
    document: Uint8Array,
    timestamp: PdfDocumentTimeStampSnapshot,
    options: PAdESDocumentTimeStampVerifyOptions,
  ): Promise<PAdESDocumentTimeStampReport> {
    try {
      if (
        timestamp.subFilter !== "ETSI.RFC3161" ||
        !Number.isSafeInteger(timestamp.revision) ||
        timestamp.revision < 1
      ) {
        throw new TypeError(
          "The PDF document timestamp dictionary has invalid profile metadata.",
        );
      }
      const revisionLength = timestamp.byteRange[2] + timestamp.byteRange[3];
      const signedBytes = extractPdfSignedBytes(
        document,
        timestamp.byteRange,
        revisionLength,
        { start: timestamp.byteRange[1], end: timestamp.byteRange[2] },
      );
      const derLength = getDerElementLength(timestamp.contents);
      assertZeroPadding(timestamp.contents, derLength);
      const token = timestamp.contents.subarray(0, derLength);
      const readDssValidationData = this.#pdf.readDssValidationData;
      const validationData: PdfDssValidationData =
        typeof readDssValidationData === "function"
          ? await readDssValidationData.call(
              this.#pdf,
              document,
              timestamp.fieldName,
            )
          : Object.freeze({
              certificates: Object.freeze([]),
              ocspResponses: Object.freeze([]),
              crls: Object.freeze([]),
            });
      const safeValidationData = snapshotTimestampDss(validationData);
      const revocationEvidence = [
        ...safeValidationData.ocspResponses,
        ...validationData.crls,
      ];
      const intermediates = [
        ...(options.intermediates ?? []),
        ...safeValidationData.certificates,
      ];
      const validation = await validateTimeStampToken(token, signedBytes, {
        signatureProviders: options.signatureProviders,
        certificateProvider: this.#certificates,
        trustProvider: options.trustProvider,
        trustAnchors: options.trustAnchors,
        intermediates: Object.freeze(
          intermediates.map((item) => new Uint8Array(item)),
        ),
        messageImprintTarget: signedBytes,
        revocationEvidence: Object.freeze(revocationEvidence),
      });
      const validationMaterialEmbedded =
        validation.certificateChain !== undefined &&
        validation.certificateChain.every(
          (certificate): boolean =>
            equalBytes(certificate, validation.tsaCertificate!) ||
            options.trustAnchors.some((anchor): boolean =>
              equalBytes(anchor, certificate),
            ) ||
            (validation.embeddedCertificates ?? []).some((embedded): boolean =>
              equalBytes(embedded, certificate),
            ) ||
            safeValidationData.certificates.some((embedded): boolean =>
              equalBytes(embedded, certificate),
            ),
        );
      const revocationEvidenceEmbedded =
        safeValidationData.ocspResponses.length > 0 ||
        safeValidationData.crls.length > 0;
      return reportFromValidation(
        timestamp,
        validation,
        validationMaterialEmbedded,
        revocationEvidenceEmbedded,
      );
    } catch (error: unknown) {
      return Object.freeze({
        fieldName: timestamp.fieldName,
        revision: timestamp.revision,
        status: "invalid",
        revocationStatus: "indeterminate",
        validationMaterialEmbedded: false,
        revocationEvidenceEmbedded: false,
        diagnostics: Object.freeze([
          Object.freeze({
            code: "DOCUMENT_TIMESTAMP_INVALID",
            severity: "error" as const,
            message: errorMessage(error),
          }),
        ]),
      });
    }
  }
}

function preparedDocumentTimeStampInput(
  prepared: PreparedPdfDocumentTimeStamp,
): Uint8Array {
  const gap = {
    start: prepared.contentsOffset,
    end: prepared.contentsOffset + prepared.contentsCapacity * 2 + 2,
  };
  return extractPdfSignedBytes(
    prepared.document,
    prepared.byteRange,
    prepared.document.length,
    gap,
  );
}

function reportFromValidation(
  timestamp: PdfDocumentTimeStampSnapshot,
  validation: TimeStampTokenValidationResult,
  validationMaterialEmbedded: boolean,
  revocationEvidenceEmbedded: boolean,
): PAdESDocumentTimeStampReport {
  return Object.freeze({
    fieldName: timestamp.fieldName,
    revision: timestamp.revision,
    status: validation.status,
    ...(validation.generationTime === undefined
      ? {}
      : { generationTime: new Date(validation.generationTime) }),
    ...(validation.tsaCertificate === undefined
      ? {}
      : { tsaCertificate: new Uint8Array(validation.tsaCertificate) }),
    revocationStatus: validation.revocationStatus ?? "not-evaluated",
    validationMaterialEmbedded,
    revocationEvidenceEmbedded,
    diagnostics: Object.freeze(
      validation.diagnostics.map((item) => Object.freeze({ ...item })),
    ),
  });
}

function createUniqueFieldName(
  snapshot: Awaited<ReturnType<PdfBackend["inspect"]>>,
  requested?: string,
): string {
  if (requested !== undefined) {
    if (
      typeof requested !== "string" ||
      requested.trim().length === 0 ||
      requested.length > SECURITY_LIMITS.maxPdfFieldNameLength ||
      /[\u0000-\u001f\u007f]/.test(requested)
    ) {
      throw new TypeError(
        "Document timestamp fieldName must be a non-empty string of at most 256 characters.",
      );
    }
    if (
      snapshot.fields.some((field) => field.name === requested) ||
      (snapshot.documentTimeStamps ?? []).some(
        (item) => item.fieldName === requested,
      ) ||
      snapshot.signatures.some((item) => item.fieldName === requested)
    ) {
      throw new TypeError('PDF field "' + requested + '" already exists.');
    }
    return requested;
  }
  const occupied = new Set<string>([
    ...snapshot.fields.map((field) => field.name),
    ...snapshot.signatures.map((item) => item.fieldName),
    ...(snapshot.documentTimeStamps ?? []).map((item) => item.fieldName),
  ]);
  let suffix = (snapshot.documentTimeStamps?.length ?? 0) + 1;
  let candidate = "DocTimeStamp" + suffix;
  while (occupied.has(candidate)) {
    suffix += 1;
    candidate = "DocTimeStamp" + suffix;
  }
  return candidate;
}

function readTimestampDataRecord(
  input: unknown,
  allowed: readonly string[],
  label: string,
): Readonly<Record<string, unknown>> {
  if (typeof input !== "object" || input === null || Array.isArray(input)) {
    throw new TypeError(label + " must be a plain object.");
  }
  let prototype: object | null;
  let descriptors: PropertyDescriptorMap;
  try {
    prototype = Object.getPrototypeOf(input) as object | null;
    descriptors = Object.getOwnPropertyDescriptors(input);
  } catch (error: unknown) {
    throw new TypeError(label + " could not be inspected safely.", { cause: error });
  }
  if (prototype !== Object.prototype && prototype !== null) {
    throw new TypeError(label + " must be a plain object.");
  }
  const result: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
  for (const key of Reflect.ownKeys(descriptors)) {
    if (typeof key !== "string" || !allowed.includes(key)) {
      throw new TypeError(label + " contains an unsupported property.");
    }
    const descriptor = descriptors[key];
    if (!descriptor || !("value" in descriptor)) {
      throw new TypeError(label + " must not contain accessors.");
    }
    result[key] = descriptor.value;
  }
  return Object.freeze(result);
}

function readTimestampArray(input: unknown, label: string, required: boolean): readonly unknown[] | undefined {
  if (input === undefined && !required) return undefined;
  if (!Array.isArray(input) || input.length > SECURITY_LIMITS.maxCollectionItems || (required && input.length === 0)) {
    throw new RangeError(label + " must be a non-empty or optional bounded array.");
  }
  const array: readonly unknown[] = input;
  const descriptors: Record<string, PropertyDescriptor> = Object.getOwnPropertyDescriptors(array);
  const keys = Reflect.ownKeys(array);
  if (keys.length !== array.length + 1 || !keys.includes("length")) {
    throw new TypeError(label + " must not contain sparse or custom array properties.");
  }
  const values: unknown[] = [];
  for (let index = 0; index < array.length; index += 1) {
    const descriptor = descriptors[String(index)];
    if (!descriptor || !("value" in descriptor)) {
      throw new TypeError(label + " must not contain accessor elements or holes.");
    }
    values.push(descriptor.value);
  }
  return Object.freeze(values);
}

function snapshotCertificateBytes(input: unknown, label: string, required: boolean): readonly Uint8Array[] | undefined {
  const values = readTimestampArray(input, label, required);
  if (values === undefined) return undefined;
  return Object.freeze(values.map((value: unknown) => {
    if (!(value instanceof Uint8Array) || value.length === 0 || value.length > 1024 * 1024) {
      throw new RangeError(label + " entries must be non-empty DER certificate bytes within 1 MiB.");
    }
    return new Uint8Array(value);
  }));
}

function readTimestampBytes(input: unknown, label: string, maximum: number, allowEmpty = false): Uint8Array {
  if (!(input instanceof Uint8Array) || (!allowEmpty && input.length === 0) || input.length > maximum) {
    throw new RangeError(label + " must be byte data within the package size limit.");
  }
  return new Uint8Array(input);
}

function snapshotTimestampPdfInspection(input: PdfDocumentSnapshot, documentLength: number): PdfDocumentSnapshot {
  const value = readTimestampDataRecord(input, ["pdfVersion", "byteLength", "revisionCount", "encrypted", "signatures", "documentTimeStamps", "fields"], "PdfDocumentSnapshot");
  if (typeof value.pdfVersion !== "string" || value.pdfVersion.length === 0 || value.pdfVersion.length > 16 || !Number.isSafeInteger(value.byteLength) || value.byteLength !== documentLength || !Number.isSafeInteger(value.revisionCount) || (value.revisionCount as number) < 1 || (value.revisionCount as number) > SECURITY_LIMITS.maxPdfIndirectObjects || typeof value.encrypted !== "boolean") {
    throw new TypeError("PdfBackend.inspect returned an invalid document snapshot.");
  }
  if (!Array.isArray(value.signatures)) throw new TypeError("PdfBackend.inspect must return a signatures array.");
  const signatures = readTimestampArray(value.signatures, "PDF signatures", false) ?? Object.freeze([]);
  const safeSignatures: PdfSignatureSnapshot[] = signatures.map((candidate: unknown) => {
    const signature = readTimestampDataRecord(candidate, ["fieldName", "subFilter", "byteRange", "contents", "signerInfoCount", "revision", "fieldLock", "docMdpPermission"], "PDF signature snapshot");
    if (typeof signature.fieldName !== "string" || signature.fieldName.length === 0 || signature.fieldName.length > SECURITY_LIMITS.maxPdfFieldNameLength || typeof signature.subFilter !== "string" || signature.subFilter.length === 0 || signature.subFilter.length > 128 || signature.signerInfoCount !== 1 || !Number.isSafeInteger(signature.revision) || (signature.revision as number) < 1 || (signature.revision as number) > (value.revisionCount as number)) {
      throw new TypeError("PDF signature snapshot is invalid or outside supported limits.");
    }
    const range = readTimestampArray(signature.byteRange, "PDF signature ByteRange", true)!;
    if (range.length !== 4 || range.some((item) => !Number.isSafeInteger(item) || (item as number) < 0 || (item as number) > documentLength)) {
      throw new TypeError("PDF signature ByteRange is invalid.");
    }
    return Object.freeze({
      fieldName: signature.fieldName,
      subFilter: signature.subFilter,
      byteRange: Object.freeze(range.slice()) as PdfSignatureSnapshot["byteRange"],
      contents: readTimestampBytes(signature.contents, "PDF signature Contents", SECURITY_LIMITS.maxPdfContentsBytes),
      signerInfoCount: 1,
      revision: signature.revision as number,
    });
  });
  if (safeSignatures.length > SECURITY_LIMITS.maxPdfSignatures) throw new RangeError("PDF signature count exceeds the package ceiling.");
  const timestamps = readTimestampArray(value.documentTimeStamps, "PDF document timestamps", false);
  const safeTimestamps = timestamps === undefined ? undefined : Object.freeze(timestamps.map((candidate: unknown) => {
    const timestamp = readTimestampDataRecord(candidate, ["fieldName", "subFilter", "byteRange", "contents", "revision"], "PDF document timestamp snapshot");
    if (typeof timestamp.fieldName !== "string" || timestamp.fieldName.length === 0 || timestamp.fieldName.length > SECURITY_LIMITS.maxPdfFieldNameLength || timestamp.subFilter !== "ETSI.RFC3161" || !Number.isSafeInteger(timestamp.revision) || (timestamp.revision as number) < 1 || (timestamp.revision as number) > (value.revisionCount as number)) {
      throw new TypeError("PDF document timestamp snapshot is invalid.");
    }
    const range = readTimestampArray(timestamp.byteRange, "PDF timestamp ByteRange", true)!;
    if (range.length !== 4 || range.some((item) => !Number.isSafeInteger(item) || (item as number) < 0 || (item as number) > documentLength)) {
      throw new TypeError("PDF timestamp ByteRange is invalid.");
    }
    return Object.freeze({
      fieldName: timestamp.fieldName,
      subFilter: "ETSI.RFC3161" as const,
      byteRange: Object.freeze(range.slice()) as PdfSignatureSnapshot["byteRange"],
      contents: readTimestampBytes(timestamp.contents, "PDF timestamp Contents", SECURITY_LIMITS.maxPdfContentsBytes),
      revision: timestamp.revision as number,
    });
  }));
  if (!Array.isArray(value.fields)) throw new TypeError("PdfBackend.inspect must return a fields array.");
  const fields = readTimestampArray(value.fields, "PDF fields", false) ?? Object.freeze([]);
  const safeFields = Object.freeze(fields.map((field: unknown) => createPdfSignatureFieldOptions(field as Parameters<typeof createPdfSignatureFieldOptions>[0])));
  return Object.freeze({
    pdfVersion: value.pdfVersion,
    byteLength: value.byteLength as number,
    revisionCount: value.revisionCount as number,
    encrypted: value.encrypted,
    signatures: Object.freeze(safeSignatures),
    ...(safeTimestamps === undefined ? {} : { documentTimeStamps: safeTimestamps }),
    fields: safeFields,
  });
}

function snapshotTimestampDss(input: PdfDssValidationData): PdfDssValidationData {
  const value = readTimestampDataRecord(input, ["certificates", "ocspResponses", "crls"], "PDF DSS validation data");
  let totalBytes = 0;
  let totalItems = 0;
  const copyCollection = (candidate: unknown, label: string): readonly Uint8Array[] => {
    const values = readTimestampArray(candidate, label, false) ?? Object.freeze([]);
    if (values.length > SECURITY_LIMITS.maxDssItemsPerKind) throw new RangeError(label + " exceeds the per-kind DSS item limit.");
    return Object.freeze(values.map((item: unknown) => {
      const bytes = readTimestampBytes(item, label + " DER item", SECURITY_LIMITS.maxPdfContentsBytes);
      totalItems += 1;
      totalBytes += bytes.byteLength;
      if (totalItems > SECURITY_LIMITS.maxCollectionItems || !Number.isSafeInteger(totalBytes) || totalBytes > SECURITY_LIMITS.maxDssTotalBytes) {
        throw new RangeError("PDF DSS data exceeds the aggregate byte or item-count ceiling.");
      }
      const decoded = strictAsn1Codec.decodeDer(bytes, DEFAULT_ASN1_LIMITS);
      if (decoded.tagClass !== 0 || decoded.tagNumber !== 16 || !decoded.constructed) {
        throw new TypeError(label + " items must be DER SEQUENCE values.");
      }
      return bytes;
    }));
  };
  return Object.freeze({
    certificates: copyCollection(value.certificates, "DSS certificates"),
    ocspResponses: copyCollection(value.ocspResponses, "DSS OCSP responses"),
    crls: copyCollection(value.crls, "DSS CRLs"),
  });
}

type TimestampPdfBackend = Pick<
  PdfBackend,
  "inspect" | "prepareDocumentTimeStamp" | "embedDocumentTimeStamp" | "readDssValidationData"
>;

function assertPreparedDocumentTimeStampUnchanged(
  expected: PreparedPdfDocumentTimeStamp,
  candidate: PreparedPdfDocumentTimeStamp,
): void {
  const actual = snapshotPreparedPdfSignature(candidate);
  if (
    actual.fieldName !== expected.fieldName ||
    actual.contentsOffset !== expected.contentsOffset ||
    actual.contentsCapacity !== expected.contentsCapacity ||
    actual.revision !== expected.revision ||
    actual.byteRange.some((offset, index) => offset !== expected.byteRange[index]) ||
    !equalBytes(actual.document, expected.document)
  ) {
    throw new TypeError("Prepared PDF document timestamp changed after the backend returned it.");
  }
}

function snapshotTimestampPdfBackend(input: PdfBackend): TimestampPdfBackend {
  if (typeof input !== "object" || input === null) throw new TypeError("A PdfBackend instance is required.");
  const inspectRaw = readTimestampBoundMethod<PdfBackend["inspect"]>(input, "inspect", "PdfBackend.inspect");
  const preparedBySnapshot = new WeakMap<PreparedPdfDocumentTimeStamp, PreparedPdfDocumentTimeStamp>();
  const inspect: PdfBackend["inspect"] = async (document) => {
    assertTimestampDocument(document);
    const stable = new Uint8Array(document);
    return snapshotTimestampPdfInspection(await inspectRaw(stable), stable.length);
  };
  const optionalMethod = <K extends "prepareDocumentTimeStamp" | "embedDocumentTimeStamp" | "readDssValidationData">(key: K): PdfBackend[K] => {
    const descriptorValue = readTimestampStablePropertyOptional(input, key, "PdfBackend." + key);
    if (descriptorValue === undefined) return undefined as PdfBackend[K];
    if (typeof descriptorValue !== "function") throw new TypeError("PdfBackend." + key + " must be a function.");
    return (descriptorValue as (...args: never[]) => unknown).bind(input) as PdfBackend[K];
  };
  const prepareRaw = optionalMethod("prepareDocumentTimeStamp");
  const embedRaw = optionalMethod("embedDocumentTimeStamp");
  const readDssRaw = optionalMethod("readDssValidationData");
  const prepareDocumentTimeStamp: PdfBackend["prepareDocumentTimeStamp"] = prepareRaw === undefined ? undefined : async (document, fieldName, capacity) => {
    assertTimestampDocument(document);
    if (typeof fieldName !== "string" || fieldName.length === 0 || fieldName.length > SECURITY_LIMITS.maxPdfFieldNameLength || !Number.isSafeInteger(capacity) || capacity < 1 || capacity > SECURITY_LIMITS.maxPdfContentsBytes) throw new RangeError("PDF document timestamp preparation options exceed supported limits.");
    const rawPrepared = await prepareRaw.call(input, new Uint8Array(document), fieldName, capacity);
    const safePrepared = snapshotPreparedPdfSignature(rawPrepared);
    preparedBySnapshot.set(safePrepared, rawPrepared);
    return safePrepared;
  };
  const embedDocumentTimeStamp: PdfBackend["embedDocumentTimeStamp"] = embedRaw === undefined ? undefined : async (prepared, token) => {
    const rawPrepared = preparedBySnapshot.get(prepared);
    if (!rawPrepared) {
      throw new TypeError("PDF document timestamp revision was not prepared by this backend instance.");
    }
    assertPreparedDocumentTimeStampUnchanged(prepared, rawPrepared);
    const safeToken = readTimestampBytes(token, "RFC 3161 TimeStampToken", SECURITY_LIMITS.maxTsaResponseBytes);
    preparedBySnapshot.delete(prepared);
    const result = await embedRaw.call(input, rawPrepared, safeToken);
    assertTimestampDocument(result);
    return new Uint8Array(result);
  };
  const readDssValidationData: PdfBackend["readDssValidationData"] = readDssRaw === undefined ? undefined : async (document, fieldName) => {
    assertTimestampDocument(document);
    if (typeof fieldName !== "string" || fieldName.length === 0 || fieldName.length > SECURITY_LIMITS.maxPdfFieldNameLength) throw new TypeError("DSS field name is invalid.");
    return snapshotTimestampDss(await readDssRaw.call(input, new Uint8Array(document), fieldName));
  };
  return Object.freeze({
    inspect,
    ...(prepareDocumentTimeStamp === undefined ? {} : { prepareDocumentTimeStamp }),
    ...(embedDocumentTimeStamp === undefined ? {} : { embedDocumentTimeStamp }),
    ...(readDssValidationData === undefined ? {} : { readDssValidationData }),
  });
}

function readTimestampStablePropertyOptional(input: object, key: string, label: string): unknown {
  let current: object | null = input;
  let depth = 0;
  try {
    while (current !== null && depth < 16) {
      const descriptor = Object.getOwnPropertyDescriptor(current, key);
      if (descriptor) {
        if (!("value" in descriptor)) throw new TypeError(label + " must not be an accessor.");
        return descriptor.value;
      }
      current = Object.getPrototypeOf(current) as object | null;
      depth += 1;
    }
  } catch (error: unknown) {
    if (error instanceof TypeError && error.message.includes("accessor")) throw error;
    throw new TypeError(label + " could not be inspected safely.", { cause: error });
  }
  return undefined;
}
function snapshotTimestampCertificateProvider(input: CertificateProvider): CertificateProvider {
  if (typeof input !== "object" || input === null) throw new TypeError("A CertificateProvider instance is required.");
  const inspectRaw = readTimestampBoundMethod<CertificateProvider["inspect"]>(input, "inspect", "CertificateProvider.inspect");
  const matchesRaw = readTimestampBoundMethod<CertificateProvider["matchesPublicKey"]>(input, "matchesPublicKey", "CertificateProvider.matchesPublicKey");
  const inspect: CertificateProvider["inspect"] = async (certificate) => {
    const safe = readTimestampBytes(certificate, "X.509 certificate", 1024 * 1024);
    const result = await inspectRaw(safe);
    if (typeof result !== "object" || result === null) throw new TypeError("CertificateProvider.inspect returned invalid metadata.");
    const metadata = readTimestampDataRecord(result, ["subject", "issuer", "serialNumber", "notBefore", "notAfter", "publicKeyAlgorithm", "publicKey", "keyUsage", "isCa", "issuerNameDer", "subjectKeyIdentifier", "subjectNameDer", "extendedKeyUsage", "extendedKeyUsageCritical"], "CertificateMetadata");
    if (typeof metadata.subject !== "string" || metadata.subject.length === 0 || metadata.subject.length > 4096 || typeof metadata.issuer !== "string" || metadata.issuer.length === 0 || metadata.issuer.length > 4096 || /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(metadata.subject + metadata.issuer) || !(metadata.notBefore instanceof Date) || !Number.isFinite(metadata.notBefore.getTime()) || !(metadata.notAfter instanceof Date) || !Number.isFinite(metadata.notAfter.getTime()) || metadata.notAfter.getTime() <= metadata.notBefore.getTime()) throw new TypeError("CertificateProvider returned invalid certificate identity or validity metadata.");
    const serialNumber = readTimestampBytes(metadata.serialNumber, "Certificate serial number", 128);
    const publicKey = readTimestampBytes(metadata.publicKey, "Certificate public key", SECURITY_LIMITS.maxAsn1Bytes);
    const algorithm = readTimestampDataRecord(metadata.publicKeyAlgorithm, ["oid", "parameters"], "Certificate SubjectPublicKeyInfo algorithm");
    if (typeof algorithm.oid !== "string" || algorithm.oid.length === 0 || algorithm.oid.length > 256 || (algorithm.parameters !== undefined && (!(algorithm.parameters instanceof Uint8Array) || algorithm.parameters.length > SECURITY_LIMITS.maxAsn1Bytes))) throw new TypeError("Certificate public-key algorithm metadata is invalid.");
    const keyUsage = readTimestampArray(metadata.keyUsage, "Certificate keyUsage", true)!;
    if (keyUsage.length > 32 || keyUsage.some(value => typeof value !== "string" || value.length === 0 || value.length > 64)) throw new TypeError("Certificate keyUsage metadata is invalid.");
    if (metadata.isCa !== undefined && typeof metadata.isCa !== "boolean") throw new TypeError("Certificate isCa metadata must be boolean.");
    if (metadata.extendedKeyUsageCritical !== undefined && typeof metadata.extendedKeyUsageCritical !== "boolean") throw new TypeError("Certificate extendedKeyUsageCritical metadata must be boolean.");
    return Object.freeze({
      subject: metadata.subject,
      issuer: metadata.issuer,
      serialNumber,
      notBefore: new Date(metadata.notBefore.getTime()),
      notAfter: new Date(metadata.notAfter.getTime()),
      publicKeyAlgorithm: copyAlgorithmIdentifier({ oid: algorithm.oid, ...(algorithm.parameters === undefined ? {} : { parameters: new Uint8Array(algorithm.parameters as Uint8Array) }) }),
      publicKey,
      keyUsage: Object.freeze(keyUsage.slice() as string[]),
      ...(metadata.isCa === undefined ? {} : { isCa: metadata.isCa as boolean }),
      ...(metadata.issuerNameDer === undefined ? {} : { issuerNameDer: readTimestampBytes(metadata.issuerNameDer, "Certificate issuer name DER", 1024 * 1024) }),
      ...(metadata.subjectKeyIdentifier === undefined ? {} : { subjectKeyIdentifier: readTimestampBytes(metadata.subjectKeyIdentifier, "Certificate subject key identifier", 1024) }),
      ...(metadata.subjectNameDer === undefined ? {} : { subjectNameDer: readTimestampBytes(metadata.subjectNameDer, "Certificate subject name DER", 1024 * 1024) }),
      ...(metadata.extendedKeyUsage === undefined ? {} : { extendedKeyUsage: Object.freeze((readTimestampArray(metadata.extendedKeyUsage, "Certificate extendedKeyUsage", false) ?? []).map((value: unknown) => { if (typeof value !== "string" || value.length === 0 || value.length > 256) throw new TypeError("Certificate extended key usage is invalid."); return value; })) }),
      ...(metadata.extendedKeyUsageCritical === undefined ? {} : { extendedKeyUsageCritical: metadata.extendedKeyUsageCritical as boolean }),
    });
  };
  const matchesPublicKey: CertificateProvider["matchesPublicKey"] = async (certificate, publicKey) => {
    const result = await matchesRaw(readTimestampBytes(certificate, "X.509 certificate", 1024 * 1024), readTimestampBytes(publicKey, "Certificate public key", SECURITY_LIMITS.maxAsn1Bytes));
    if (typeof result !== "boolean") throw new TypeError("CertificateProvider.matchesPublicKey must return a boolean.");
    return result;
  };
  return Object.freeze({ inspect, matchesPublicKey });
}
function readTimestampStableProperty(input: object, key: string, label: string): unknown {
  let current: object | null = input;
  let depth = 0;
  try {
    while (current !== null && depth < 16) {
      const descriptor = Object.getOwnPropertyDescriptor(current, key);
      if (descriptor) {
        if (!("value" in descriptor)) {
          throw new TypeError(label + " must not be an accessor property.");
        }
        return descriptor.value;
      }
      current = Object.getPrototypeOf(current) as object | null;
      depth += 1;
    }
  } catch (error: unknown) {
    if (error instanceof TypeError && error.message.includes("accessor")) throw error;
    throw new TypeError(label + " could not be inspected safely.", { cause: error });
  }
  throw new TypeError(label + " is missing.");
}

function readTimestampBoundMethod<T extends (...args: never[]) => unknown>(
  input: object,
  key: string,
  label: string,
): T {
  const value = readTimestampStableProperty(input, key, label);
  if (typeof value !== "function") {
    throw new TypeError(label + " must be a function.");
  }
  return (value as T).bind(input) as T;
}
function snapshotTimestampProviders(input: unknown): readonly SignatureProvider[] {
  const values = readTimestampArray(input, "Document timestamp signatureProviders", true)!;
  return Object.freeze(values.map((candidate: unknown) => {
    if (typeof candidate !== "object" || candidate === null) {
      throw new TypeError("Document timestamp SignatureProvider is invalid.");
    }
    const id = readTimestampStableProperty(candidate, "id", "Document timestamp SignatureProvider.id");
    const algorithm = readTimestampStableProperty(candidate, "algorithm", "Document timestamp SignatureProvider.algorithm");
    const sign = readTimestampBoundMethod<SignatureProvider["sign"]>(candidate, "sign", "Document timestamp SignatureProvider.sign");
    const verify = readTimestampBoundMethod<SignatureProvider["verify"]>(candidate, "verify", "Document timestamp SignatureProvider.verify");
    if (typeof id !== "string" || id.trim().length === 0 || id.length > 256 || typeof algorithm !== "object" || algorithm === null) {
      throw new TypeError("Document timestamp SignatureProvider has an invalid contract.");
    }
    const identifier = readTimestampDataRecord(algorithm, ["oid", "parameters"], "Document timestamp SignatureProvider AlgorithmIdentifier");
    if (typeof identifier.oid !== "string" || (identifier.parameters !== undefined && !(identifier.parameters instanceof Uint8Array))) {
      throw new TypeError("Document timestamp SignatureProvider AlgorithmIdentifier is malformed.");
    }
    return Object.freeze({
      id,
      algorithm: copyAlgorithmIdentifier({
        oid: identifier.oid,
        ...(identifier.parameters === undefined ? {} : { parameters: new Uint8Array(identifier.parameters as Uint8Array) }),
      }),
      sign,
      verify,
    });
  }));
}

function snapshotTimestampTrustProvider(input: unknown): TrustProvider {
  if (typeof input !== "object" || input === null) {
    throw new TypeError("Document timestamp TrustProvider is required.");
  }
  const validate = readTimestampBoundMethod<TrustProvider["validate"]>(input, "validate", "Document timestamp TrustProvider.validate");
  return Object.freeze({ validate });
}

function snapshotVerifyOptions(input: PAdESDocumentTimeStampVerifyOptions): PAdESDocumentTimeStampVerifyOptions {
  const value = readTimestampDataRecord(input, [
    "signatureProviders", "trustProvider", "trustAnchors", "intermediates",
    "tsaProvider", "timeoutMs", "maxAttempts", "nonce", "policyOid",
    "fieldName", "digestAlgorithmOid", "contentsCapacity",
  ], "Document timestamp verification options");
  const signatureProviders = snapshotTimestampProviders(value.signatureProviders);
  const trustAnchors = snapshotCertificateBytes(value.trustAnchors, "Document timestamp trustAnchors", true)!;
  const intermediates = snapshotCertificateBytes(value.intermediates, "Document timestamp intermediates", false);
  return Object.freeze({
    signatureProviders,
    trustProvider: snapshotTimestampTrustProvider(value.trustProvider),
    trustAnchors,
    ...(intermediates === undefined ? {} : { intermediates }),
  });
}

function snapshotCreateOptions(input: PAdESDocumentTimeStampOptions): PAdESDocumentTimeStampOptions {
  const value = readTimestampDataRecord(input, [
    "signatureProviders", "trustProvider", "trustAnchors", "intermediates",
    "tsaProvider", "timeoutMs", "maxAttempts", "nonce", "policyOid",
    "fieldName", "digestAlgorithmOid", "contentsCapacity",
  ], "Document timestamp creation options");
  const verify = snapshotVerifyOptions(value as unknown as PAdESDocumentTimeStampVerifyOptions);
  const provider = value.tsaProvider;
  if (typeof provider !== "object" || provider === null) {
    throw new TypeError("An explicit RFC 3161 TsaProvider is required.");
  }
  const timestamp = readTimestampBoundMethod<TsaProvider["timestamp"]>(
    provider,
    "timestamp",
    "Document timestamp TsaProvider.timestamp",
  );
  const timeoutMs = value.timeoutMs;
  const maxAttempts = value.maxAttempts ?? 1;
  if (!Number.isSafeInteger(timeoutMs) || (timeoutMs as number) < 100 || (timeoutMs as number) > SECURITY_LIMITS.maxTsaTimeoutMs || !Number.isSafeInteger(maxAttempts) || (maxAttempts as number) < 1 || (maxAttempts as number) > 3) {
    throw new RangeError("Document timestamp timeout/retry settings exceed supported limits.");
  }
  if (value.nonce !== undefined && (!(value.nonce instanceof Uint8Array) || value.nonce.length === 0 || value.nonce.length > 32)) {
    throw new RangeError("Document timestamp nonce must contain between 1 and 32 bytes.");
  }
  if (value.policyOid !== undefined && (typeof value.policyOid !== "string" || value.policyOid.length > 256)) {
    throw new TypeError("Document timestamp policy OID must be a bounded string.");
  }
  if (value.fieldName !== undefined && (typeof value.fieldName !== "string" || value.fieldName.length === 0 || value.fieldName.length > SECURITY_LIMITS.maxPdfFieldNameLength)) {
    throw new TypeError("Document timestamp fieldName is invalid or oversized.");
  }
  if (value.digestAlgorithmOid !== undefined && (typeof value.digestAlgorithmOid !== "string" || value.digestAlgorithmOid.length > 256)) {
    throw new TypeError("Document timestamp digest OID must be a bounded string.");
  }
  const capacity = value.contentsCapacity;
  if (capacity !== undefined && (!Number.isSafeInteger(capacity) || (capacity as number) < 1024 || (capacity as number) > Math.min(MAX_TIMESTAMP_CAPACITY, SECURITY_LIMITS.maxPdfContentsBytes))) {
    throw new RangeError("Document timestamp Contents capacity exceeds supported limits.");
  }
  const tsaProvider: TsaProvider = Object.freeze({ timestamp });
  return Object.freeze({
    ...verify,
    tsaProvider,
    timeoutMs: timeoutMs as number,
    maxAttempts: maxAttempts as number,
    ...(value.nonce === undefined ? {} : { nonce: new Uint8Array(value.nonce as Uint8Array) }),
    ...(value.policyOid === undefined ? {} : { policyOid: value.policyOid as string }),
    ...(value.fieldName === undefined ? {} : { fieldName: value.fieldName as string }),
    ...(value.digestAlgorithmOid === undefined ? {} : { digestAlgorithmOid: value.digestAlgorithmOid as string }),
    ...(capacity === undefined ? {} : { contentsCapacity: capacity as number }),
  });
}
function validateCreateOptions(options: PAdESDocumentTimeStampOptions): void {
  validateVerifyOptions(options);
  if (
    !options.tsaProvider ||
    typeof options.tsaProvider.timestamp !== "function"
  ) {
    throw new TypeError("An explicit RFC 3161 TsaProvider is required.");
  }
  if (
    !Number.isSafeInteger(options.timeoutMs) ||
    options.timeoutMs < 100 ||
    options.timeoutMs > 120_000
  ) {
    throw new RangeError(
      "RFC 3161 document timestamp timeoutMs must be between 100 and 120000 milliseconds.",
    );
  }
  const attempts = options.maxAttempts ?? 1;
  if (!Number.isSafeInteger(attempts) || attempts < 1 || attempts > 3) {
    throw new RangeError(
      "RFC 3161 document timestamp maxAttempts must be an integer from 1 to 3.",
    );
  }
  if (options.nonce !== undefined && attempts !== 1) {
    throw new TypeError(
      "A caller-supplied RFC 3161 nonce cannot be reused across retries.",
    );
  }
  const capacity = options.contentsCapacity ?? DEFAULT_TIMESTAMP_CAPACITY;
  if (
    !Number.isSafeInteger(capacity) ||
    capacity < 1024 ||
    capacity > MAX_TIMESTAMP_CAPACITY
  ) {
    throw new RangeError(
      "Document timestamp Contents capacity must be between 1024 and 16777216 octets.",
    );
  }
}

function validateVerifyOptions(
  options: PAdESDocumentTimeStampVerifyOptions,
): void {
  if (
    !options ||
    typeof options !== "object" ||
    !Array.isArray(options.signatureProviders) ||
    options.signatureProviders.length === 0 ||
    options.signatureProviders.length > SECURITY_LIMITS.maxCollectionItems ||
    !options.trustProvider ||
    typeof options.trustProvider.validate !== "function" ||
    !Array.isArray(options.trustAnchors) ||
    options.trustAnchors.length === 0 ||
    options.trustAnchors.length > SECURITY_LIMITS.maxCollectionItems ||
    (options.intermediates !== undefined &&
      (!Array.isArray(options.intermediates) ||
        options.intermediates.length > SECURITY_LIMITS.maxCollectionItems))
  ) {
    throw new TypeError(
      "Document timestamp validation requires bounded TSA signature providers, TrustProvider, and trust anchors.",
    );
  }
  const providers: readonly unknown[] = options.signatureProviders as readonly unknown[];
  const trustCertificates: readonly unknown[] = [
    ...(options.trustAnchors as readonly unknown[]),
    ...((options.intermediates ?? []) as readonly unknown[]),
  ];
  for (const candidate of providers) {
    if (typeof candidate !== "object" || candidate === null) {
      throw new TypeError("Document timestamp SignatureProvider has an invalid contract.");
    }
    const provider = candidate as SignatureProvider;
    if (typeof provider.verify !== "function" || typeof provider.sign !== "function") {
      throw new TypeError("Document timestamp SignatureProvider has an invalid contract.");
    }
  }
  for (const certificate of trustCertificates) {
    if (!(certificate instanceof Uint8Array) || certificate.length === 0 || certificate.length > 1024 * 1024) {
      throw new RangeError("Document timestamp trust certificates must be non-empty DER bytes within 1 MiB.");
    }
  }
}

function assertTimestampDocument(document: unknown): asserts document is Uint8Array {
  if (!(document instanceof Uint8Array) || document.length === 0) {
    throw new TypeError("PDF document must be a non-empty Uint8Array.");
  }
  if (document.length > SECURITY_LIMITS.maxPdfDocumentBytes) {
    throw new RangeError("PDF document exceeds the package hard document byte ceiling.");
  }
}
function selectDigestAlgorithm(options: PAdESDocumentTimeStampOptions): string {
  // RFC 3161 document timestamps use the configured digest preference only
  // when it is a supported digest OID. SHA-256 is the interoperable default.
  const candidate = options.digestAlgorithmOid ?? "2.16.840.1.101.3.4.2.1";
  DIGEST_ALGORITHM_REGISTRY.require(candidate);
  return candidate;
}

function digestBytes(oid: string, bytes: Uint8Array): Uint8Array {
  const descriptor = DIGEST_ALGORITHM_REGISTRY.require(oid);
  const name = descriptor.name.toLowerCase().replace("-", "");
  const digest = new Uint8Array(createHash(name).update(bytes).digest());
  if (digest.length !== descriptor.outputLength) {
    throw new TypeError(
      "Digest implementation returned an unexpected RFC 3161 output length.",
    );
  }
  return digest;
}

async function requestWithTimeout(
  provider: TsaProvider,
  requestDer: Uint8Array,
  timeoutMs: number,
): Promise<Uint8Array> {
  if (!(requestDer instanceof Uint8Array) || requestDer.length === 0 || requestDer.length > SECURITY_LIMITS.maxTsaRequestBytes) {
    throw new RangeError("RFC 3161 TimeStampReq exceeds the package hard byte ceiling.");
  }
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => {
      controller.abort();
      reject(new Error("RFC 3161 document timestamp request timed out."));
    }, timeoutMs);
  });
  try {
    const response = await Promise.race([
      Promise.resolve().then(() => provider.timestamp(new Uint8Array(requestDer), { timeoutMs, signal: controller.signal })),
      timeout,
    ]);
    if (!(response instanceof Uint8Array) || response.length === 0 || response.length > SECURITY_LIMITS.maxTsaResponseBytes) {
      throw new RangeError("RFC 3161 TimeStampResp must be non-empty bytes within the package hard response limit.");
    }
    return new Uint8Array(response);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}
function assertZeroPadding(contents: Uint8Array, derLength: number): void {
  if (derLength <= 0 || derLength > contents.length) {
    throw new TypeError(
      "Document timestamp Contents does not contain a complete DER token.",
    );
  }
  for (let index = derLength; index < contents.length; index += 1) {
    if (contents[index] !== 0) {
      throw new TypeError(
        "Document timestamp Contents padding must consist only of zero octets.",
      );
    }
  }
}

function errorMessage(error: unknown): string {
  return error instanceof Error
    ? error.message
    : "Unknown RFC 3161 document timestamp error.";
}


Object.freeze(PAdESDocumentTimeStampService.prototype);
Object.freeze(PAdESDocumentTimeStampService);
