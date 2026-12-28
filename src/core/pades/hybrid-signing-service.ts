import { KeyId } from "@majikah/majik-key";
import { SIGNATURE_HANDLER_REGISTRY } from "@majikah/majik-signature";
import type { SignatureHandler } from "@majikah/majik-signature";
import { MajikKeyAdapter } from "../../adapters/majik-key/key-provider.js";
import { MajikSignatureAdapter } from "../../adapters/majik-signature/signer-provider.js";
import type { Asn1Codec } from "../asn1/codec.js";
import type { CertificateProvider } from "../certificate/certificate-provider.js";
import type { PdfBackend } from "../pdf/pdf-backend.js";
import { ALGORITHM_IDENTIFIER_REGISTRY } from "../crypto/algorithm-registry.js";
import type { SigningKeyReference } from "../crypto/key-provider.js";
import type { SignatureProvider } from "../crypto/signer-provider.js";
import type { VerificationStatus } from "../validation/types.js";
import { SECURITY_LIMITS } from "../security/limits.js";
import { createPdfSignatureFieldOptions } from "../utils/constructors.js";
import {
  PADES_HYBRID_SIGNATURE_ALGORITHM_OIDS,
  PADES_HYBRID_SIGNATURE_PROFILE_ID,
  SIGNATURE_PROFILE_PADES_ED25519_MLDSA65,
} from "./hybrid-profile.js";
import { createHybridPAdESBaselineService } from "./baseline-bb-service.js";
import type { PAdESBaselineService } from "./baseline-bb-service.js";
import type {
  PAdESHybridSigner,
  PAdESHybridSignOptions,
  PAdESHybridSignResult,
  PAdESHybridVerifyOptions,
  PAdESHybridVerificationReport,
  PAdESSignOptions,
  PAdESSigner,
  PAdESVerificationReport,
} from "../../protocol/v1/types.js";

/** Build a read-only verifier from an already-published Majik Signature handler. */
function readHybridComponentOptions(input: unknown): PAdESSignOptions {
  if (typeof input !== "object" || input === null || Array.isArray(input)) {
    throw new TypeError("Each hybrid component requires a plain PAdES signing options object.");
  }
  let prototype: object | null;
  let descriptors: PropertyDescriptorMap;
  try {
    prototype = Object.getPrototypeOf(input) as object | null;
    descriptors = Object.getOwnPropertyDescriptors(input);
  } catch (error: unknown) {
    throw new TypeError("Hybrid component options could not be inspected safely.", { cause: error });
  }
  if (prototype !== Object.prototype && prototype !== null) {
    throw new TypeError("Hybrid component options must be plain objects.");
  }
  const allowed = ["profile", "field", "contentsCapacity", "allowExperimentalAlgorithms", "timestamp"];
  const values: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
  for (const key of Reflect.ownKeys(descriptors)) {
    if (typeof key !== "string" || !allowed.includes(key)) {
      throw new TypeError("Hybrid component options contain an unsupported property.");
    }
    const descriptor = descriptors[key];
    if (!descriptor || !("value" in descriptor)) {
      throw new TypeError("Hybrid component options must not contain accessors.");
    }
    values[key] = descriptor.value;
  }
  if (values.profile !== "B-B" && values.profile !== "B-T") {
    throw new TypeError("Hybrid component profile must be B-B or B-T.");
  }
  const field = createPdfSignatureFieldOptions(values.field as PAdESSignOptions["field"]);
  const timestamp: PAdESSignOptions["timestamp"] | undefined =
    values.timestamp as PAdESSignOptions["timestamp"] | undefined;
  const capacity = values.contentsCapacity;
  if (
    capacity !== undefined &&
    (!Number.isSafeInteger(capacity) ||
      (capacity as number) < 1 ||
      (capacity as number) > SECURITY_LIMITS.maxPdfContentsBytes)
  ) {
    throw new RangeError("Hybrid component Contents capacity exceeds supported bounds.");
  }
  if (
    values.allowExperimentalAlgorithms !== undefined &&
    typeof values.allowExperimentalAlgorithms !== "boolean"
  ) {
    throw new TypeError("Hybrid component allowExperimentalAlgorithms must be boolean.");
  }
  return Object.freeze({
    profile: values.profile,
    field,
    ...(capacity === undefined ? {} : { contentsCapacity: capacity as number }),
    ...(values.allowExperimentalAlgorithms === undefined
      ? {}
      : { allowExperimentalAlgorithms: values.allowExperimentalAlgorithms as boolean }),
    ...(timestamp === undefined ? {} : { timestamp }),
  });
}

function readHybridSigner(input: PAdESHybridSigner): PAdESHybridSigner {
  if (typeof input !== "object" || input === null) {
    throw new TypeError("Hybrid PAdES signer must be an object.");
  }
  let descriptors: PropertyDescriptorMap;
  try {
    descriptors = Object.getOwnPropertyDescriptors(input);
  } catch (error: unknown) {
    throw new TypeError("Hybrid PAdES signer could not be inspected safely.", { cause: error });
  }
  for (const key of Reflect.ownKeys(descriptors)) {
    if (key !== "account" && key !== "certificates") {
      throw new TypeError("Hybrid PAdES signer contains an unsupported property.");
    }
    const descriptor = descriptors[key as string];
    if (!descriptor || !("value" in descriptor)) {
      throw new TypeError("Hybrid PAdES signer must not contain accessor properties.");
    }
  }
  const accountDescriptor = descriptors.account;
  const certificatesDescriptor = descriptors.certificates;
  if (
    !accountDescriptor ||
    !("value" in accountDescriptor) ||
    !certificatesDescriptor ||
    !("value" in certificatesDescriptor)
  ) {
    throw new TypeError("Hybrid PAdES signer must provide an account and two certificates.");
  }
  const certificates: unknown = certificatesDescriptor.value;
  if (typeof certificates !== "object" || certificates === null) {
    throw new TypeError("Hybrid PAdES certificates must be a plain data record.");
  }
  let certificateDescriptors: PropertyDescriptorMap;
  let certificatePrototype: object | null;
  try {
    certificateDescriptors = Object.getOwnPropertyDescriptors(certificates);
    certificatePrototype = Object.getPrototypeOf(certificates) as object | null;
  } catch (error: unknown) {
    throw new TypeError("Hybrid PAdES certificates could not be inspected safely.", { cause: error });
  }
  if (certificatePrototype !== Object.prototype && certificatePrototype !== null) {
    throw new TypeError("Hybrid PAdES certificates must be a plain object.");
  }
  const ed = certificateDescriptors.ed25519;
  const ml = certificateDescriptors.mlDsa65;
  if (
    !ed || !("value" in ed) ||
    !ml || !("value" in ml) ||
    Reflect.ownKeys(certificateDescriptors).some((key) => key !== "ed25519" && key !== "mlDsa65")
  ) {
    throw new TypeError("Hybrid PAdES certificates require exactly two data properties.");
  }
  if (
    !(ed.value instanceof Uint8Array) ||
    ed.value.length === 0 ||
    ed.value.length > 1024 * 1024 ||
    !(ml.value instanceof Uint8Array) ||
    ml.value.length === 0 ||
    ml.value.length > 1024 * 1024
  ) {
    throw new RangeError("Hybrid PAdES certificates must be non-empty DER bytes within 1 MiB each.");
  }
  return Object.freeze({
    account: accountDescriptor.value as PAdESHybridSigner["account"],
    certificates: Object.freeze({
      ed25519: new Uint8Array(ed.value),
      mlDsa65: new Uint8Array(ml.value),
    }),
  });
}

function createVerificationProvider(keyId: string): SignatureProvider {
  const handler: SignatureHandler | undefined =
    SIGNATURE_HANDLER_REGISTRY.get(keyId);
  const mapping = ALGORITHM_IDENTIFIER_REGISTRY.resolveForKey(keyId);
  if (!handler || !mapping || handler.keyId !== keyId) {
    throw new TypeError(
      "Majik Signature does not expose a matching verification handler for " +
        keyId,
    );
  }
  return Object.freeze({
    id: "majik-signature:" + keyId,
    algorithm: mapping.signatureAlgorithm,
    async sign(
      _message: Uint8Array,
      _keyReference: SigningKeyReference,
    ): Promise<Uint8Array> {
      throw new TypeError("This Majik Signature adapter is verification-only.");
    },
    async verify(
      message: Uint8Array,
      signature: Uint8Array,
      publicKey: Uint8Array,
    ): Promise<boolean> {
      return Boolean(await handler.verify({ message, signature, publicKey }));
    },
  });
}

/** Combine two independent validation dimensions without allowing a partial pass. */
function readHybridOptions(input: unknown): Readonly<Record<string, unknown>> {
  if (typeof input !== "object" || input === null || Array.isArray(input)) {
    throw new TypeError("Hybrid PAdES options must be a plain object.");
  }
  let prototype: object | null;
  let descriptors: PropertyDescriptorMap;
  try {
    prototype = Object.getPrototypeOf(input) as object | null;
    descriptors = Object.getOwnPropertyDescriptors(input);
  } catch (error: unknown) {
    throw new TypeError("Hybrid PAdES options could not be inspected safely.", { cause: error });
  }
  if (prototype !== Object.prototype && prototype !== null) {
    throw new TypeError("Hybrid PAdES options must be a plain object.");
  }
  const allowed = [
    "ed25519", "mlDsa65", "ed25519FieldName", "mlDsa65FieldName",
    "trustProvider", "trustAnchors", "intermediates", "validationTime",
    "signatureProviders", "additionalPermittedAlgorithms",
    "allowExperimentalAlgorithms", "timestampSignatureProviders",
    "timestampTrustProvider", "timestampTrustAnchors", "timestampIntermediates",
  ];
  const result: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
  for (const key of Reflect.ownKeys(descriptors)) {
    if (typeof key !== "string" || !allowed.includes(key)) {
      throw new TypeError("Hybrid PAdES options contain an unsupported property.");
    }
    const descriptor = descriptors[key];
    if (!descriptor || !("value" in descriptor)) {
      throw new TypeError("Hybrid PAdES options must not contain accessor properties.");
    }
    result[key] = descriptor.value;
  }
  return Object.freeze(result);
}

function combineOverall(
  ed25519: VerificationStatus,
  mlDsa65: VerificationStatus,
): VerificationStatus {
  if (ed25519 === "invalid" || mlDsa65 === "invalid") return "invalid";
  if (ed25519 === "valid" && mlDsa65 === "valid") return "valid";
  if (ed25519 === "unsupported" || mlDsa65 === "unsupported")
    return "unsupported";
  return "indeterminate";
}

/** Resolve exactly one report for a named field and require its standalone OID. */
function requireHybridReport(
  reports: readonly PAdESVerificationReport[],
  fieldName: string,
  expectedAlgorithmOid: string,
): PAdESVerificationReport {
  const matches = reports.filter(
    (report) => report.signatureFieldName === fieldName,
  );
  if (matches.length !== 1) {
    throw new TypeError(
      "Expected exactly one PAdES signature report for field " +
        fieldName +
        "; found " +
        matches.length +
        ".",
    );
  }
  const report = matches[0]!;
  if (report.signatureAlgorithm?.oid !== expectedAlgorithmOid) {
    throw new TypeError(
      "PAdES signature field " +
        fieldName +
        " does not use the required algorithm OID " +
        expectedAlgorithmOid +
        ".",
    );
  }
  return report;
}

/** Optional codec and clock injection for deterministic hybrid-signing tests. */
export interface PAdESHybridSigningServiceOptions {
  /** Bounded ASN.1 codec used by each serial PAdES signature. */
  readonly codec?: Asn1Codec;
  /** Clock used for certificate validity and timestamp-policy evaluation. */
  readonly now?: () => Date;
}

/**
 * Orchestrates Ed25519 + ML-DSA-65 PAdES signing through one Majik Key account.
 *
 * Both key slots are checked before certificate parsing or PDF mutation. Each
 * algorithm is emitted as an ordinary PAdES signature in its own incremental
 * revision, with exactly one CMS SignerInfo and its own matching certificate.
 */
export class PAdESHybridSigningService {
  readonly #baseline: PAdESBaselineService;

  /**
   * @param pdf Incremental PDF backend.
   * @param certificates X.509 certificate inspection and key-binding provider.
   * @param options Optional ASN.1 codec and deterministic clock.
   */
  constructor(
    pdf: PdfBackend,
    certificates: CertificateProvider,
    options: PAdESHybridSigningServiceOptions = {},
  ) {
    this.#baseline = createHybridPAdESBaselineService(
      pdf,
      certificates,
      options,
    );
    Object.freeze(this);
  }

  /**
   * Append the Ed25519 signature followed by the ML-DSA-65 signature.
   *
   * The Majik Key account must be unlocked and must contain both required
   * standalone key slots. Each certificate must match its corresponding key.
   *
   * @param document Unsigned or previously signed PDF bytes.
   * @param signer Majik Key account and the two corresponding X.509 certificates.
   * @param options Component profile, PDF field, and optional timestamp settings.
   * @returns The final PDF and both component signature results.
   */
  async sign(
    document: Uint8Array,
    signer: PAdESHybridSigner,
    options: PAdESHybridSignOptions,
  ): Promise<PAdESHybridSignResult> {
    if (!(document instanceof Uint8Array) || document.length === 0) {
      throw new TypeError("PDF document must be a non-empty Uint8Array.");
    }
    if (document.length > SECURITY_LIMITS.maxPdfDocumentBytes) {
      throw new RangeError("PDF document exceeds the package hard document byte ceiling.");
    }
    document = new Uint8Array(document);
    const safeOptions = readHybridOptions(options);
    const safeSigner = readHybridSigner(signer);
    if (
      !safeSigner.account ||
      !safeSigner.certificates ||
      !safeOptions.ed25519 ||
      !safeOptions.mlDsa65
    ) {
      throw new TypeError(
        "PAdES hybrid signing requires one Majik Key account, two certificates, and two component option sets.",
      );
    }
    const edOptions: PAdESSignOptions = readHybridComponentOptions(safeOptions.ed25519);
    const mlOptions: PAdESSignOptions = readHybridComponentOptions(safeOptions.mlDsa65);
    if (
      edOptions.profile !== mlOptions.profile ||
      (edOptions.profile !== "B-B" && edOptions.profile !== "B-T")
    ) {
      throw new TypeError(
        "Both hybrid components must use the same supported PAdES B-B or B-T profile.",
      );
    }
    if (
      !edOptions.field?.name ||
      !mlOptions.field?.name ||
      edOptions.field.name === mlOptions.field.name
    ) {
      throw new TypeError(
        "PAdES hybrid signing requires two distinct, non-empty PDF signature field names.",
      );
    }
    for (const [label, certificate] of [
      ["Ed25519", safeSigner.certificates.ed25519],
      ["ML-DSA-65", safeSigner.certificates.mlDsa65],
    ] as const) {
      if (
        !(certificate instanceof Uint8Array) ||
        certificate.length === 0 ||
        certificate.length > 1024 * 1024
      ) {
        throw new TypeError(
          "A non-empty DER X.509 certificate is required for the " +
            label +
            " component.",
        );
      }
    }

    const keyProvider = new MajikKeyAdapter(safeSigner.account);
    const references = keyProvider.hybridReferences();
    if (safeSigner.account.isLocked) {
      throw new Error(
        "MajikKey is locked. Unlock it before PAdES hybrid signing.",
      );
    }
    const signatures = new MajikSignatureAdapter(
      keyProvider,
      ALGORITHM_IDENTIFIER_REGISTRY,
    );
    const ed25519Signer: PAdESSigner = Object.freeze({
      certificate: new Uint8Array(safeSigner.certificates.ed25519),
      provider: signatures.require(KeyId.ED25519),
      keyReference: references.ed25519,
      keyProvider,
    });
    const mlDsa65Signer: PAdESSigner = Object.freeze({
      certificate: new Uint8Array(safeSigner.certificates.mlDsa65),
      provider: signatures.require(KeyId.ML_DSA_65),
      keyReference: references.mlDsa65,
      keyProvider,
    });

    const ed25519Result = await this.#baseline.sign(
      document,
      ed25519Signer,
      edOptions,
    );
    const mlDsa65Result = await this.#baseline.sign(
      ed25519Result.document,
      mlDsa65Signer,
      mlOptions,
    );

    return Object.freeze({
      document: new Uint8Array(mlDsa65Result.document),
      profile: PADES_HYBRID_SIGNATURE_PROFILE_ID,
      requiredKeyIds: SIGNATURE_PROFILE_PADES_ED25519_MLDSA65,
      signatures: Object.freeze({
        ed25519: ed25519Result,
        mlDsa65: mlDsa65Result,
      }),
    });
  }

  /**
   * Verify the two named PAdES signatures and require both component algorithms.
   *
   * @param document PDF containing both serial signatures.
   * @param options Names of the Ed25519 and ML-DSA-65 fields plus trust policy.
   * @returns Independent component reports and a fail-closed combined status.
   */
  async verify(
    document: Uint8Array,
    options: PAdESHybridVerifyOptions,
  ): Promise<PAdESHybridVerificationReport> {
    const safeOptions = readHybridOptions(options);
    const ed25519FieldName = safeOptions.ed25519FieldName;
    const mlDsa65FieldName = safeOptions.mlDsa65FieldName;
    if (
      !(document instanceof Uint8Array) ||
      document.length === 0 ||
      document.length > SECURITY_LIMITS.maxPdfDocumentBytes ||
      typeof ed25519FieldName !== "string" ||
      ed25519FieldName.length === 0 ||
      typeof mlDsa65FieldName !== "string" ||
      mlDsa65FieldName.length === 0 ||
      ed25519FieldName === mlDsa65FieldName
    ) {
      throw new TypeError(
        "Hybrid verification requires a PDF and two distinct, non-empty signature field names.",
      );
    }
    if (
      ed25519FieldName.length > SECURITY_LIMITS.maxPdfFieldNameLength ||
      mlDsa65FieldName.length > SECURITY_LIMITS.maxPdfFieldNameLength ||
      (Array.isArray(safeOptions.signatureProviders)
        ? safeOptions.signatureProviders.length
        : 0) > SECURITY_LIMITS.maxCollectionItems
    ) {
      throw new RangeError("Hybrid verification field names or provider collection exceed supported limits.");
    }
    document = new Uint8Array(document);
    const verifyOptions = safeOptions as unknown as PAdESHybridVerifyOptions;
    if (
      verifyOptions.signatureProviders !== undefined &&
      !Array.isArray(verifyOptions.signatureProviders)
    ) {
      throw new TypeError("Hybrid verification signatureProviders must be an array.");
    }
    const suppliedSignatureProviders: readonly SignatureProvider[] =
      verifyOptions.signatureProviders ?? [];
    const signatureProviders: readonly SignatureProvider[] = Object.freeze([
      ...suppliedSignatureProviders,
      createVerificationProvider(KeyId.ED25519),
      createVerificationProvider(KeyId.ML_DSA_65),
    ]);
    const reports = await this.#baseline.verify(document, {
      ...verifyOptions,
      signatureProviders,
    });
    const ed25519 = requireHybridReport(
      reports,
      ed25519FieldName,
      PADES_HYBRID_SIGNATURE_ALGORITHM_OIDS.ed25519,
    );
    const mlDsa65 = requireHybridReport(
      reports,
      mlDsa65FieldName,
      PADES_HYBRID_SIGNATURE_ALGORITHM_OIDS.mlDsa65,
    );
    return Object.freeze({
      profile: PADES_HYBRID_SIGNATURE_PROFILE_ID,
      ed25519,
      mlDsa65,
      overall: combineOverall(ed25519.overall, mlDsa65.overall),
    });
  }
}


// Prevent runtime replacement of hybrid signing and verification methods.
Object.freeze(PAdESHybridSigningService.prototype);
Object.freeze(PAdESHybridSigningService);
