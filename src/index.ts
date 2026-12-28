/** Public protocol-versioned facade and default registry. */
export { MajikPAdES, PADES_PROTOCOL_REGISTRY } from "./majik-pades.js";
export { ProtocolHandlerRegistry } from "./protocol/protocol-registry.js";
export type { PAdESProtocolHandler } from "./protocol/protocol-handler.js";
export * from "./protocol/v1/index.js";
/** Canonical PAdES profile model and helpers, exported by ./profiles. */
export * from "./core/pades/profiles.js";
/** Provider contracts and registries. */
export type { SignatureProvider } from "./core/crypto/signer-provider.js";
export { SignatureProviderRegistry } from "./core/crypto/provider-registry.js";
export type {
  KeyProvider,
  SigningKeyReference,
} from "./core/crypto/key-provider.js";
export type { CertificateProvider } from "./core/certificate/certificate-provider.js";
export { NodeX509CertificateProvider } from "./core/certificate/x509-provider.js";
export type {
  CertificateMetadata,
  TrustDiagnostic,
} from "./core/certificate/types.js";
export {
  createPAdESCertificateSigningRequest,
} from "./core/certificate/certificate-request.js";
export type {
  PAdESCertificateRequestSubject,
  PAdESCertificateSigningRequestOptions,
  PAdESCertificateSigningRequest,
} from "./core/certificate/certificate-request.js";
export {
  createPAdESHybridSigner,
} from "./core/pades/hybrid-signer.js";
export type {
  TrustProvider,
  TrustValidationInput,
  TrustValidationResult,
} from "./core/certificate/trust-provider.js";
export type {
  PAdESValidationTargetRole,
  PAdESValidationMaterialRequest,
  PAdESValidationMaterial,
  PAdESValidationMaterialProvider,
} from "./core/certificate/validation-material-provider.js";
export * from "./core/timestamp/index.js";
export * from "./core/pdf/index.js";
export * from "./core/asn1/index.js";
export * from "./core/cms/index.js";
export { PAdESBaselineService } from "./core/pades/baseline-bb-service.js";
export { PAdESHybridSigningService } from "./core/pades/hybrid-signing-service.js";
export type { PAdESHybridSigningServiceOptions } from "./core/pades/hybrid-signing-service.js";
export {
  SIGNATURE_PROFILE_PADES_ED25519_MLDSA65,
  PADES_HYBRID_SIGNATURE_PROFILE_ID,
  PADES_HYBRID_SIGNATURE_ALGORITHM_OIDS,
} from "./core/pades/hybrid-profile.js";
export { evaluatePAdESBaselineBLT } from "./core/pades/baseline-blt.js";
export type {
  PAdESBaselineBLTInput,
  PAdESRevocationStatus,
} from "./core/pades/baseline-blt.js";
export { PAdESLongTermValidationService } from "./core/pades/long-term-validation-service.js";
export type {
  PAdESLongTermTrustOptions,
  PAdESLongTermValidationOptions,
  PAdESLongTermValidationResult,
  PAdESLongTermSignatureResult,
} from "./core/pades/long-term-validation-service.js";
export { PAdESDocumentTimeStampService } from "./core/pades/document-timestamp-service.js";
export type {
  PAdESDocumentTimeStampOptions,
  PAdESDocumentTimeStampVerifyOptions,
  PAdESDocumentTimeStampReport,
  PAdESDocumentTimeStampResult,
} from "./core/pades/document-timestamp-service.js";
export { PAdESArchivalValidationService } from "./core/pades/archival-validation-service.js";
export type {
  PAdESArchivalValidationOptions,
  PAdESArchivalVerifyOptions,
  PAdESArchivalVerificationResult,
  PAdESArchivalValidationResult,
} from "./core/pades/archival-validation-service.js";
export { evaluatePAdESBaselineBLTA } from "./core/pades/baseline-b-lta.js";
export type {
  PAdESBaselineBLTAInput,
  PAdESBaselineBLTASignatureInput,
  PAdESBaselineBLTADocumentTimeStampInput,
} from "./core/pades/baseline-b-lta.js";
export * from "./core/pades/baseline-bb.js";
export type {
  PAdESDiagnostic,
  PAdESProfileValidationResult,
  VerificationStatus,
} from "./core/validation/types.js";
/** Standards/protocol constants and stable errors. */
export * from "./core/constants.js";
export * from "./core/errors.js";
/** Majik-backed adapters. */
export * from "./adapters/majik-signature/index.js";
export * from "./adapters/majik-key/index.js";
/** Pure utility API, canonically implemented under core/utils. */
export * from "./core/utils/index.js";
/** Registry-derived CMS/X.509 capability policy. */
export * from "./core/crypto/algorithm-identifiers.js";
export * from "./core/crypto/algorithm-registry.js";
export * from "./core/crypto/digest-registry.js";
export * from "./core/crypto/capability-resolver.js";

/** Required direct PDF runtime dependency, lazily loaded when the adapter is created. */
export * from "./adapters/libpdf-core/index.js";
