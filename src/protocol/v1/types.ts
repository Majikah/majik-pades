import type { MajikKey } from "@majikah/majik-key";
import type { PAdESProfileId } from "../../core/pades/profiles.js";
import type {
  SIGNATURE_PROFILE_PADES_ED25519_MLDSA65,
  PADES_HYBRID_SIGNATURE_PROFILE_ID,
} from "../../core/pades/hybrid-profile.js";
import type { SignatureProvider } from "../../core/crypto/signer-provider.js";
import type {
  SigningKeyReference,
  KeyProvider,
} from "../../core/crypto/key-provider.js";
import type { AlgorithmIdentifier } from "../../core/crypto/algorithm-identifiers.js";
import type { TrustProvider } from "../../core/certificate/trust-provider.js";
import type { TsaProvider } from "../../core/timestamp/tsa-provider.js";
import type { TimestampOptions } from "../../core/timestamp/types.js";
import type { PdfSignatureFieldOptions } from "../../core/pdf/types.js";
import type {
  PAdESDiagnostic,
  VerificationStatus,
} from "../../core/validation/types.js";

/** Signer inputs for one PDF signature; each PAdES signature contains one SignerInfo. */
export interface PAdESSigner {
  /** DER-encoded X.509 end-entity signing certificate. */
  readonly certificate: Uint8Array;
  /** Low-level provider used to sign the DER SET-encoded CMS signed attributes. */
  readonly provider: SignatureProvider;
  /** Opaque, non-secret Majik Key reference. */
  readonly keyReference: SigningKeyReference;
  /** Public-key custody adapter bound to the same key account/reference. */
  readonly keyProvider: KeyProvider;
}

/** Explicit RFC 3161 transport, signature-verification, and TSA trust policy for B-T. */
export interface PAdESTimestampOptions extends TimestampOptions {
  readonly tsaProvider: TsaProvider;
  /** Public verification providers for TSA token signatures. */
  readonly signatureProviders: readonly SignatureProvider[];
  /** Explicit certificate-path validator and trust anchors for the TSA certificate. */
  readonly trustProvider: TrustProvider;
  readonly trustAnchors: readonly Uint8Array[];
  readonly intermediates?: readonly Uint8Array[];
}

/** Options for a PAdES signing operation. */
export interface PAdESSignOptions {
  /** B-B, or B-T when a complete RFC 3161 timestamp policy is supplied. */
  readonly profile: PAdESProfileId;
  /** Required visible or invisible signature-widget placement. */
  readonly field: PdfSignatureFieldOptions;
  /** Fixed CMS reservation in octets; defaults to the protocol's conservative capacity. */
  readonly contentsCapacity?: number;
  /** Permit a Majik Key experimental algorithm only with explicit opt-in. */
  readonly allowExperimentalAlgorithms?: boolean;
  /** Required for B-T; prohibited for B-B. */
  readonly timestamp?: PAdESTimestampOptions;
}

/** Result of a PDF signing operation. */
export interface PAdESSignResult {
  readonly document: Uint8Array;
  readonly profile: PAdESProfileId;
  readonly signatureFieldName: string;
  readonly signatureAlgorithm: AlgorithmIdentifier;
  readonly digestAlgorithm: AlgorithmIdentifier;
  readonly revision: number;
}

/** Caller-supplied trust and verification policy. */
export interface PAdESVerifyOptions {
  /** Optional implementation for caller-selected certificate path policy. */
  readonly trustProvider?: TrustProvider;
  /** Explicit trust anchors; embedded certificates are never anchors. */
  readonly trustAnchors?: readonly Uint8Array[];
  /** Additional caller-supplied intermediate certificates. */
  readonly intermediates?: readonly Uint8Array[];
  /** Explicit time used by the trust provider; no ambient trust time is assumed. */
  readonly validationTime?: Date;
  /** Signature providers for algorithms the caller has deliberately enabled. */
  readonly signatureProviders?: readonly SignatureProvider[];
  /**
   * Explicitly enabled external AlgorithmIdentifiers for verification-only
   * providers. The caller is responsible for ensuring the selected ETSI
   * cryptographic policy permits each exact identifier and parameter set.
   */
  readonly additionalPermittedAlgorithms?: readonly AlgorithmIdentifier[];
  readonly allowExperimentalAlgorithms?: boolean;
  /** TSA token signature verifiers; timestamps are never trusted from embedded certificates alone. */
  readonly timestampSignatureProviders?: readonly SignatureProvider[];
  /** Explicit trust path policy for timestamp-authority certificates. */
  readonly timestampTrustProvider?: TrustProvider;
  readonly timestampTrustAnchors?: readonly Uint8Array[];
  readonly timestampIntermediates?: readonly Uint8Array[];
}

/**
 * Independent status for integrity, cryptographic validity, certificate trust,
 * time evidence, profile conformance, and post-signature modifications.
 */
export interface PAdESVerificationReport {
  readonly signatureFieldName?: string;
  readonly pdfIntegrity: VerificationStatus;
  readonly cryptographicSignature: VerificationStatus;
  readonly certificatePath: VerificationStatus;
  readonly revocation: VerificationStatus;
  readonly timestamp: VerificationStatus;
  readonly profileId?: PAdESProfileId;
  readonly profileEdition: string;
  readonly profileConformance: VerificationStatus;
  readonly documentModifications: VerificationStatus;
  /** Overall cryptographic/PAdES result; certificate trust remains a separate dimension. */
  readonly overall: VerificationStatus;
  readonly signatureAlgorithm?: AlgorithmIdentifier;
  readonly digestAlgorithm?: AlgorithmIdentifier;
  readonly diagnostics: readonly PAdESDiagnostic[];
}

/**
 * One Majik Key account and the two matching X.509 certificates required by
 * the serial Ed25519 + ML-DSA-65 PAdES hybrid workflow.
 */
export interface PAdESHybridSigner {
  /** Unlocked account containing both KeyId.ED25519 and KeyId.ML_DSA_65. */
  readonly account: MajikKey;
  /** Each certificate must bind the corresponding standalone public key. */
  readonly certificates: Readonly<{
    /** Certificate whose SubjectPublicKeyInfo is Ed25519. */
    readonly ed25519: Uint8Array;
    /** Certificate whose SubjectPublicKeyInfo is ML-DSA-65. */
    readonly mlDsa65: Uint8Array;
  }>;
}

/** Component options must use the same B-B or B-T profile and distinct field names. */
export interface PAdESHybridSignOptions {
  /** Ed25519 signing configuration. */
  readonly ed25519: PAdESSignOptions;
  /** ML-DSA-65 signing configuration. */
  readonly mlDsa65: PAdESSignOptions;
}

/** Result of the two-revision MajikPAdES hybrid signing operation. */
export interface PAdESHybridSignResult {
  /** Final PDF after both signatures have been appended. */
  readonly document: Uint8Array;
  /** Stable hybrid orchestration profile identifier. */
  readonly profile: typeof PADES_HYBRID_SIGNATURE_PROFILE_ID;
  /** Exact Majik Key slots required by this profile. */
  readonly requiredKeyIds: typeof SIGNATURE_PROFILE_PADES_ED25519_MLDSA65;
  /** Individual ordinary PAdES signature results in signing order. */
  readonly signatures: Readonly<{
    /** First signature and first incremental PDF revision. */
    readonly ed25519: PAdESSignResult;
    /** Second signature and later incremental PDF revision. */
    readonly mlDsa65: PAdESSignResult;
  }>;
}

/** Verification options identifying the two required hybrid signature fields. */
export interface PAdESHybridVerifyOptions extends PAdESVerifyOptions {
  /** Field containing the Ed25519 signature. */
  readonly ed25519FieldName: string;
  /** Field containing the ML-DSA-65 signature. */
  readonly mlDsa65FieldName: string;
}

/** Independent component reports and their fail-closed combined result. */
export interface PAdESHybridVerificationReport {
  /** Stable hybrid orchestration profile identifier. */
  readonly profile: typeof PADES_HYBRID_SIGNATURE_PROFILE_ID;
  /** Ed25519 PAdES signature result. */
  readonly ed25519: PAdESVerificationReport;
  /** ML-DSA-65 PAdES signature result. */
  readonly mlDsa65: PAdESVerificationReport;
  /** Valid only when both required signatures are valid. */
  readonly overall: VerificationStatus;
}
