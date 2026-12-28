import type { KeyId as MajikKeyId } from "@majikah/majik-key";
import type { FileLike } from "@majikah/majik-signature";
export type { FileLike } from "@majikah/majik-signature";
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

/** Low-level signing inputs used by the CMS/PDF service boundary. */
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

/** Internal service options after file and MajikKey inputs have been normalized. */
export interface PAdESBaselineSignOptions {
  /** B-B, or B-T when a complete RFC 3161 timestamp policy is supplied. */
  readonly profile: "B-B" | "B-T";
  /** Required visible or invisible signature-widget placement. */
  readonly field: PdfSignatureFieldOptions;
  /** Fixed CMS reservation in octets; defaults to the protocol's conservative capacity. */
  readonly contentsCapacity?: number;
  /** Permit a Majik Key experimental algorithm only with explicit opt-in. */
  readonly allowExperimentalAlgorithms?: boolean;
  /** Required for B-T; prohibited for B-B. */
  readonly timestamp?: PAdESTimestampOptions;
}

/**
 * High-level signing options for MajikPAdES.sign().
 *
 * The certificate must be an end-entity X.509 certificate whose public key
 * matches an eligible signing key held by the supplied unlocked MajikKey.
 */
export interface PAdESSignOptions extends PAdESBaselineSignOptions {
  /** DER X.509 signer certificate; accepts Majik Signature FileLike inputs. */
  readonly certificate: FileLike;
  /** Select one exact Majik Key signing algorithm; omitted selects the first eligible one. */
  readonly keyId?: MajikKeyId;
  /** Require a post-quantum-capable PAdES algorithm; no classical fallback is allowed. */
  readonly quantumResistanceRequired?: boolean;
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

/** Certificate inputs accepted by the account-bound hybrid signer factory. */
export interface PAdESHybridSignerOptions {
  /** CA-issued or self-issued DER certificates matching the two account keys. */
  readonly certificates: Readonly<{
    readonly ed25519: FileLike;
    readonly mlDsa65: FileLike;
  }>;
}

/**
 * Ephemeral, in-memory pair of PAdES signers bound to one MajikKey account.
 *
 * Private-key material is not stored in this object; each provider asks the
 * account for a scoped operation copy. Locking the account invalidates signing.
 * This is not serializable and does not represent a certificate authority.
 */
export interface PAdESHybridSigner {
  /** Account-bound Ed25519 signer with its matching X.509 certificate. */
  readonly ed25519: PAdESSigner;
  /** Account-bound ML-DSA-65 signer with its matching X.509 certificate. */
  readonly mlDsa65: PAdESSigner;
  /** Fail before document parsing when the originating account is locked or no longer has both keys. */
  assertUnlocked(): void;
}

/**
 * Options for the explicit two-revision Ed25519 + ML-DSA-65 workflow.
 *
 * Supply either an unlocked MajikKey account plus both matching certificates,
 * or a PAdESHybridSigner previously created by MajikPAdES.signerFromKey().
 * Separate certificates are required because each CMS SignerInfo has one
 * SubjectPublicKeyInfo.
 */
export interface PAdESHybridSignOptions {
  /** Required when the second argument is a MajikKey; omitted for PAdESHybridSigner input. */
  readonly certificates?: Readonly<{
    readonly ed25519: FileLike;
    readonly mlDsa65: FileLike;
  }>;
  /** Ed25519 signing configuration. */
  readonly ed25519: PAdESBaselineSignOptions;
  /** ML-DSA-65 signing configuration. */
  readonly mlDsa65: PAdESBaselineSignOptions;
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
