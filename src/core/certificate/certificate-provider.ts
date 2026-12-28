import type { CertificateMetadata } from "./types.js";
/** Certificate parsing and public-key correspondence boundary. */
export interface CertificateProvider {
  /** Inspect a DER-encoded X.509 certificate. */
  inspect(certificate: Uint8Array): Promise<CertificateMetadata>;
  /** Check exact correspondence between the certificate key and supplied raw key bytes. */
  matchesPublicKey(
    certificate: Uint8Array,
    publicKey: Uint8Array,
  ): Promise<boolean>;
}
