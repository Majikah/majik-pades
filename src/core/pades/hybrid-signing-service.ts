import { KeyId, MajikKey } from "@majikah/majik-key";
import { SIGNATURE_HANDLER_REGISTRY } from "@majikah/majik-signature";
import type { SignatureHandler } from "@majikah/majik-signature";
import { createPAdESHybridSigner } from "./hybrid-signer.js";
import type { Asn1Codec } from "../asn1/codec.js";
import type { CertificateProvider } from "../certificate/certificate-provider.js";
import type { PdfBackend } from "../pdf/pdf-backend.js";
import { ALGORITHM_IDENTIFIER_REGISTRY } from "../crypto/algorithm-registry.js";
import type { SigningKeyReference } from "../crypto/key-provider.js";
import type { SignatureProvider } from "../crypto/signer-provider.js";
import type { VerificationStatus } from "../validation/types.js";
import { SECURITY_LIMITS } from "../security/limits.js";
import { readPlainDataRecord } from "../security/untrusted-input.js";
import { normalizeToBytes, type FileLike } from "../utils/file.js";
import { createPdfSignatureFieldOptions } from "../utils/constructors.js";
import {
  PADES_HYBRID_SIGNATURE_ALGORITHM_OIDS,
  PADES_HYBRID_SIGNATURE_PROFILE_ID,
  SIGNATURE_PROFILE_PADES_ED25519_MLDSA65,
} from "./hybrid-profile.js";
import { createHybridPAdESBaselineService } from "./baseline-bb-service.js";
import type { PAdESBaselineService } from "./baseline-bb-service.js";
import type {
  PAdESHybridSignOptions,
  PAdESHybridSignResult,
  PAdESHybridVerifyOptions,
  PAdESHybridVerificationReport,
  PAdESBaselineSignOptions,
  PAdESSigner,
  PAdESHybridSigner,
  PAdESVerificationReport,
} from "../../protocol/v1/types.js";

/** Build a read-only verifier from an already-published Majik Signature handler. */
function readHybridComponentOptions(input: unknown): PAdESBaselineSignOptions {
  const values = readPlainDataRecord(
    input,
    ["profile", "field", "contentsCapacity", "allowExperimentalAlgorithms", "timestamp"],
    "Hybrid PAdES component options",
  );
  const profile = values.profile;
  if (profile !== "B-B" && profile !== "B-T") {
    throw new TypeError("Hybrid component profile must be B-B or B-T.");
  }
  const field = createPdfSignatureFieldOptions(
    values.field as PAdESBaselineSignOptions["field"],
  );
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
    profile,
    field,
    ...(capacity === undefined ? {} : { contentsCapacity: capacity as number }),
    ...(values.allowExperimentalAlgorithms === undefined
      ? {}
      : { allowExperimentalAlgorithms: values.allowExperimentalAlgorithms }),
    ...(values.timestamp === undefined
      ? {}
      : { timestamp: values.timestamp as PAdESBaselineSignOptions["timestamp"] }),
  });
}

>> {
  const values = readPlainDataRecord(
    input,
    ["ed25519", "mlDsa65"],
    "Hybrid PAdES certificates",
  );
  const [ed25519, mlDsa65] = await Promise.all([
    normalizeToBytes(
      values.ed25519 as FileLike,
      SECURITY_LIMITS.maxX509CertificateBytes,
    ),
    normalizeToBytes(
      values.mlDsa65 as FileLike,
      SECURITY_LIMITS.maxX509CertificateBytes,
    ),
  ]);
  if (ed25519.length === 0 || mlDsa65.length === 0) {
    throw new TypeError("Both hybrid signer certificates must be non-empty DER values.");
  }
  return Object.freeze({ ed25519, mlDsa65, assertUnlocked });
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
  return readPlainDataRecord(
    input,
    [
      "certificates",
      "ed25519",
      "mlDsa65",
      "ed25519FieldName",
      "mlDsa65FieldName",
      "trustProvider",
      "trustAnchors",
      "intermediates",
      "validationTime",
      "signatureProviders",
      "additionalPermittedAlgorithms",
      "allowExperimentalAlgorithms",
      "timestampSignatureProviders",
      "timestampTrustProvider",
      "timestampTrustAnchors",
      "timestampIntermediates",
    ],
    "Hybrid PAdES options",
  );
}


/** Validate the externally supplied, account-bound hybrid signer capability. */
function readHybridSigner(input: unknown): PAdESHybridSigner {
  const values = readPlainDataRecord(
    input,
    ["ed25519", "mlDsa65", "assertUnlocked"],
    "PAdES hybrid signer",
  );

  function readComponent(
    inputValue: unknown,
    expectedKeyId: string,
  ): PAdESSigner {
    const value = readPlainDataRecord(
      inputValue,
      ["certificate", "provider", "keyReference", "keyProvider"],
      "PAdES hybrid signer component",
    );
    const certificate = value.certificate;
    const provider = value.provider as PAdESSigner["provider"];
    const keyProvider = value.keyProvider as PAdESSigner["keyProvider"];
    const reference = readPlainDataRecord(
      value.keyReference,
      ["id", "keyId"],
      "PAdES hybrid signer key reference",
    );
    if (
      !(certificate instanceof Uint8Array) ||
      certificate.length === 0 ||
      !provider ||
      typeof provider.sign !== "function" ||
      typeof provider.verify !== "function" ||
      !provider.algorithm ||
      typeof provider.algorithm.oid !== "string" ||
      !keyProvider ||
      typeof keyProvider.getPublicKey !== "function" ||
      typeof keyProvider.withPrivateKey !== "function" ||
      typeof reference.id !== "string" ||
      reference.id.length === 0 ||
      reference.keyId !== expectedKeyId
    ) {
      throw new TypeError(
        "PAdES hybrid signer component is malformed or has the wrong Majik Key slot.",
      );
    }
    return Object.freeze({
      certificate: new Uint8Array(certificate),
      provider,
      keyReference: Object.freeze({
        id: reference.id,
        keyId: reference.keyId,
      }),
      keyProvider,
    });
  }

  if (typeof values.assertUnlocked !== "function") {
    throw new TypeError("PAdES hybrid signer must expose its account lock-state check.");
  }
  const assertUnlocked = values.assertUnlocked as () => void;
  assertUnlocked();

  const ed25519 = readComponent(values.ed25519, KeyId.ED25519);
  const mlDsa65 = readComponent(values.mlDsa65, KeyId.ML_DSA_65);
  if (
    ed25519.keyReference.id !== mlDsa65.keyReference.id ||
    ed25519.keyProvider !== mlDsa65.keyProvider
  ) {
    throw new TypeError(
      "Both PAdES hybrid signer components must be bound to the same Majik Key account.",
    );
  }
  return Object.freeze({ ed25519, mlDsa65, assertUnlocked });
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
  readonly #certificates: CertificateProvider;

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
    this.#certificates = certificates;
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
   * @param account Unlocked Majik Key account containing the required standalone key slots.
   * @param options Component profile, PDF field, and optional timestamp settings.
   * @returns The final PDF and both component signature results.
   */
  async sign(
    inputDocument: FileLike,
    signerOrAccount: MajikKey | PAdESHybridSigner,
    options: PAdESHybridSignOptions,
  ): Promise<PAdESHybridSignResult> {
    const safeOptions = readHybridOptions(options);
    if (!safeOptions.ed25519 || !safeOptions.mlDsa65) {
      throw new TypeError("PAdES hybrid signing requires both component option sets.");
    }
    const edOptions: PAdESBaselineSignOptions =
      readHybridComponentOptions(safeOptions.ed25519);
    const mlOptions: PAdESBaselineSignOptions =
      readHybridComponentOptions(safeOptions.mlDsa65);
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

    let signer: PAdESHybridSigner;
    if (signerOrAccount instanceof MajikKey) {
      if (signerOrAccount.isLocked) {
        throw new Error("MajikKey is locked. Unlock it before PAdES hybrid signing.");
      }
      if (safeOptions.certificates === undefined) {
        throw new TypeError(
          "Pass both matching certificates when signing with a MajikKey account.",
        );
      }
      signer = await createPAdESHybridSigner(
        signerOrAccount,
        { certificates: safeOptions.certificates as PAdESHybridSignOptions["certificates"] & {} },
        this.#certificates,
      );
    } else {
      if (safeOptions.certificates !== undefined) {
        throw new TypeError(
          "Do not pass certificates again when signing with a PAdESHybridSigner.",
        );
      }
      signer = readHybridSigner(signerOrAccount);
    }

    const document = await normalizeToBytes(
      inputDocument,
      SECURITY_LIMITS.maxPdfDocumentBytes,
    );
    if (document.length === 0) {
      throw new TypeError("PDF document must be non-empty.");
    }

    const ed25519Result = await this.#baseline.sign(
      document,
      signer.ed25519,
      edOptions,
    );
    const mlDsa65Result = await this.#baseline.sign(
      ed25519Result.document,
      signer.mlDsa65,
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
