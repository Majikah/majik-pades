import type { PAdESProfileId } from "../../core/pades/profiles.js";
import type { SignatureProvider } from "../../core/crypto/signer-provider.js";
import type { SigningKeyReference, KeyProvider } from "../../core/crypto/key-provider.js";
import type { AlgorithmIdentifier } from "../../core/crypto/algorithm-identifiers.js";
import type { TrustProvider } from "../../core/certificate/trust-provider.js";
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

/** Options for a PAdES signing operation. */
export interface PAdESSignOptions {
  /** Only B-B is implemented in protocol V1. */
  readonly profile: PAdESProfileId;
  /** Required visible or invisible signature-widget placement. */
  readonly field: PdfSignatureFieldOptions;
  /** Fixed CMS reservation in octets; defaults to the protocol's conservative capacity. */
  readonly contentsCapacity?: number;
  /** Permit a Majik Key experimental algorithm only with explicit opt-in. */
  readonly allowExperimentalAlgorithms?: boolean;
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
