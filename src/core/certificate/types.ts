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
  /** DER-encoded subject Name, used to check the optional RFC 3161 tsa directoryName. */
  readonly subjectNameDer?: Uint8Array;
  /** ExtendedKeyUsage purpose OIDs in certificate order. */
  readonly extendedKeyUsage?: readonly string[];
  /** Whether the ExtendedKeyUsage extension was marked critical. */
  readonly extendedKeyUsageCritical?: boolean;
}
/** Structured certificate or trust diagnostic. */
export interface TrustDiagnostic {
  readonly code: string;
  readonly severity: "info" | "warning" | "error";
  readonly message: string;
}
