import type { PAdESProfileId } from "../../core/pades/profiles.js";
import type { SignatureProvider } from "../../core/crypto/signer-provider.js";
import type { SigningKeyReference } from "../../core/crypto/key-provider.js";
import type { TrustProvider } from "../../core/certificate/trust-provider.js";
import type { PdfSignatureFieldOptions } from "../../core/pdf/types.js";
import type {
  PAdESDiagnostic,
  VerificationStatus,
} from "../../core/validation/types.js";
/** Signer inputs for one PDF signature; each PAdES signature contains one SignerInfo. */
export interface PAdESSigner {
  readonly certificate: Uint8Array;
  readonly provider: SignatureProvider;
  readonly keyReference: SigningKeyReference;
}
/** Options for a future PDF signing operation. */
export interface PAdESSignOptions {
  readonly profile: PAdESProfileId;
  readonly field?: PdfSignatureFieldOptions;
  readonly allowExperimentalAlgorithms?: boolean;
}
/** Result shape reserved for an implemented PDF signing operation. */
export interface PAdESSignResult {
  readonly document: Uint8Array;
  readonly profile: PAdESProfileId;
  readonly signatureFieldName: string;
}
/** Caller-supplied trust policy for future verification operations. */
export interface PAdESVerifyOptions {
  readonly trustProvider?: TrustProvider;
  readonly trustAnchors: readonly Uint8Array[];
  readonly validationTime: Date;
  readonly allowExperimentalAlgorithms?: boolean;
}
/** Independent status for integrity, cryptography, certificate trust, time, and profile conformance. */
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
  readonly overall: VerificationStatus;
  readonly diagnostics: readonly PAdESDiagnostic[];
}
