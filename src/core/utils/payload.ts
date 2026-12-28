/** Build canonical CMS signed attributes through the shared CMS implementation. */
export {
  createPadesSignedAttributes as buildPAdESSignedAttributes,
  encodeSignedAttributesForSignature as encodePAdESSigningPayload,
  readMessageDigestAttribute,
  readSigningCertificateV2Hash,
} from "../cms/attributes.js";

/** Work with the exact signed PDF ByteRange and the canonical Contents encoder. */
export {
  extractPdfSignedBytes as extractPAdESByteRangePayload,
  embedPdfContents as embedPAdESContents,
} from "../pdf/byte-range.js";

/** Encode and parse detached CMS SignedData using the bounded CMS codec. */
export {
  encodeCmsSignedData as encodePAdESCmsPayload,
  decodeCmsSignedData as parsePAdESCmsPayload,
} from "../cms/codec.js";
