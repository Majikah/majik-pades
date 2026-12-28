import type { AlgorithmIdentifier } from "../crypto/algorithm-identifiers.js";
import type { Asn1Value } from "../asn1/types.js";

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
  /** BasicConstraints cA value when the extension is present. */
  readonly isCa?: boolean;
  /** DER-encoded issuer Name, required when creating issuerAndSerialNumber. */
  readonly issuerNameDer?: Uint8Array;
  /** SubjectKeyIdentifier extension value when present. */
  readonly subjectKeyIdentifier?: Uint8Array;
}
/** Structured certificate or trust diagnostic. */
export interface TrustDiagnostic {
  readonly code: string;
  readonly severity: "info" | "warning" | "error";
  readonly message: string;
}
