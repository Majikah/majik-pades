import { createHash } from "node:crypto";
import type { CertificateProvider } from "../certificate/certificate-provider.js";
import type { TrustProvider } from "../certificate/trust-provider.js";
import type { SignatureProvider } from "../crypto/signer-provider.js";
import { copyAlgorithmIdentifier } from "../crypto/algorithm-identifiers.js";
import { DIGEST_ALGORITHM_REGISTRY } from "../crypto/digest-registry.js";
import type { PdfBackend } from "../pdf/pdf-backend.js";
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
  readonly #pdf: PdfBackend;
  readonly #certificates: CertificateProvider;

  constructor(pdf: PdfBackend, certificates: CertificateProvider) {
    this.#pdf = pdf;
    this.#certificates = certificates;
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
      const revocationEvidence = [
        ...validationData.ocspResponses,
        ...validationData.crls,
      ];
      const intermediates = [
        ...(options.intermediates ?? []),
        ...validationData.certificates,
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
            validationData.certificates.some((embedded): boolean =>
              equalBytes(embedded, certificate),
            ),
        );
      const revocationEvidenceEmbedded =
        validationData.ocspResponses.length > 0 ||
        validationData.crls.length > 0;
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
  const descriptors = Object.getOwnPropertyDescriptors(input);
  const keys = Reflect.ownKeys(input);
  if (keys.length !== input.length + 1 || !keys.includes("length")) {
    throw new TypeError(label + " must not contain sparse or custom array properties.");
  }
  const values: unknown[] = [];
  for (let index = 0; index < input.length; index += 1) {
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
  for (const provider of options.signatureProviders) {
    if (!provider || typeof provider.verify !== "function" || typeof provider.sign !== "function") {
      throw new TypeError("Document timestamp SignatureProvider has an invalid contract.");
    }
  }
  for (const certificate of [...options.trustAnchors, ...(options.intermediates ?? [])]) {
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
