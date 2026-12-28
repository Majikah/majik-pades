/** The only supported ASN.1 decoder is the bounded, canonical DER/BER codec. */
export { strictAsn1Codec } from "../asn1/strict-codec.js";

/** Parse CMS through the canonical bounded CMS codec. */
export { decodeCmsSignedData as parseCmsSignedData } from "../cms/codec.js";
export {
  validatePadesCmsStructure as validateParsedPAdESCms,
} from "../cms/validate.js";

/** Parse one X.509 certificate using the configured Node X.509 implementation. */
export { NodeX509CertificateProvider } from "../certificate/x509-provider.js";
