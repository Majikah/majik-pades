import type { AlgorithmIdentifier } from "../crypto/algorithm-identifiers.js";
/** Parsed certificate facts needed by algorithm eligibility and validation. */
export interface CertificateMetadata {
  readonly subject: string;
  readonly issuer: string;
  readonly serialNumber: Uint8Array;
  readonly notBefore: Date;
  readonly notAfter: Date;
  readonly publicKeyAlgorithm: AlgorithmIdentifier;
  readonly publicKey: Uint8Array;
  readonly keyUsage: readonly string[];
}
/** Structured certificate or trust diagnostic. */
export interface TrustDiagnostic {
  readonly code: string;
  readonly severity: "info" | "warning" | "error";
  readonly message: string;
}
