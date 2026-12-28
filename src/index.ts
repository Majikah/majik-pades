/** Public protocol-versioned facade and default registry. */
export {MajikPAdES,PADES_PROTOCOL_REGISTRY} from "./majik-pades.js";
export {ProtocolHandlerRegistry} from "./protocol/protocol-registry.js";
export type {PAdESProtocolHandler} from "./protocol/protocol-handler.js";
export * from "./protocol/v1/index.js";
/** Canonical PAdES profile model. */
export * from "./core/pades/profiles.js";
export * from "./core/pades/profile-registry.js";
/** Provider contracts and registries. */
export type {SignatureProvider} from "./core/crypto/signer-provider.js";
export {SignatureProviderRegistry} from "./core/crypto/provider-registry.js";
export type {KeyProvider,SigningKeyReference} from "./core/crypto/key-provider.js";
export type {CertificateProvider} from "./core/certificate/certificate-provider.js";
export type {CertificateMetadata,TrustDiagnostic} from "./core/certificate/types.js";
export type {TrustProvider,TrustValidationInput,TrustValidationResult} from "./core/certificate/trust-provider.js";
export type {TsaProvider} from "./core/timestamp/tsa-provider.js";
export type {TimestampOptions} from "./core/timestamp/types.js";
export type {PdfBackend} from "./core/pdf/pdf-backend.js";
export type {PdfDocumentSnapshot,PdfSignatureSnapshot,PdfSignatureFieldOptions,PreparedPdfSignature} from "./core/pdf/types.js";
export type {Asn1Codec} from "./core/asn1/codec.js";
export type {Asn1Limits,Asn1Value} from "./core/asn1/types.js";
export type {PAdESDiagnostic,PAdESProfileValidationResult,VerificationStatus} from "./core/validation/types.js";
/** Standards/protocol constants and stable errors. */
export * from "./core/constants.js";
export * from "./core/errors.js";
/** Public adapters and shared utility barrel are added in this stage. */
export * from "./adapters/majik-signature/index.js";
export * from "./adapters/majik-key/index.js";
export * from "./core/crypto/algorithm-identifiers.js";
export * from "./core/crypto/algorithm-registry.js";
export * from "./core/crypto/digest-registry.js";
export * from "./core/crypto/capability-resolver.js";
export * from "./core/utils/index.js";
