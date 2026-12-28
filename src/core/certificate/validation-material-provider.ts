import type {
  PdfDocumentTimeStampSnapshot,
  PdfSignatureSnapshot,
} from "../pdf/types.js";

/** Purpose for which a validation-data bundle is requested. */
export type PAdESValidationTargetRole =
  | "signer"
  | "timestamp-authority"
  | "document-timestamp-authority";

/**
 * A request to obtain validation material for one certificate at one validation time.
 * The provider is an explicit application boundary: implementations may use their
 * configured PKI/network policy, but must not silently trust returned certificates.
 * No PDF bytes are passed to the provider.
 */
export interface PAdESValidationMaterialRequest {
  readonly signature: PdfSignatureSnapshot | PdfDocumentTimeStampSnapshot;
  readonly role: PAdESValidationTargetRole;
  readonly targetCertificate: Uint8Array;
  readonly validationTime: Date;
}

/** DER objects returned by an explicitly configured validation-material provider. */
export interface PAdESValidationMaterial {
  /** Candidate path certificates; only certificates in the validated path are embedded. */
  readonly certificates: readonly Uint8Array[];
  /** DER-encoded RFC 6960 OCSPResponse values. */
  readonly ocspResponses: readonly Uint8Array[];
  /** DER-encoded RFC 5280 CertificateList values. */
  readonly crls: readonly Uint8Array[];
}

/**
 * Obtains certificate-chain and revocation objects. It does not make trust decisions:
 * TrustProvider validates path, responder authorization, freshness, scope and status.
 * Network-enabled implementations must enforce URI allow-lists, redirect rules,
 * timeouts, response-size limits, and SSRF protections for certificate-supplied URLs.
 */
export interface PAdESValidationMaterialProvider {
  acquire(
    input: PAdESValidationMaterialRequest,
  ): Promise<PAdESValidationMaterial>;
}
