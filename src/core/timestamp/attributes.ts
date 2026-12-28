import type { Asn1Codec } from "../asn1/codec.js";
import { DEFAULT_ASN1_LIMITS } from "../asn1/limits.js";
import { strictAsn1Codec } from "../asn1/strict-codec.js";
import type { CmsAttribute } from "../cms/types.js";
import { CMS_OIDS } from "../cms/types.js";
import { expectConstructed, expectOid, UNIVERSAL } from "../cms/asn1-helpers.js";

/** Create the CAdES signature-time-stamp unsigned attribute around a DER TimeStampToken. */
export function createSignatureTimeStampAttribute(
  tokenDer: Uint8Array,
  codec: Asn1Codec = strictAsn1Codec,
): CmsAttribute {
  if (!(tokenDer instanceof Uint8Array) || tokenDer.length === 0) {
    throw new TypeError("A DER RFC 3161 TimeStampToken is required.");
  }
  const token = codec.decodeDer(tokenDer, DEFAULT_ASN1_LIMITS);
  const fields = expectConstructed(
    token,
    0,
    UNIVERSAL.sequence,
    "RFC 3161 TimeStampToken ContentInfo SEQUENCE",
  );
  if (fields.length !== 2 ||
      expectOid(fields[0]!, "RFC 3161 TimeStampToken contentType") !== CMS_OIDS.contentInfoSignedData) {
    throw new TypeError("RFC 3161 TimeStampToken must be CMS ContentInfo wrapping SignedData.");
  }
  return Object.freeze({
    oid: CMS_OIDS.attributeSignatureTimeStampToken,
    values: Object.freeze([token]),
  });
}
