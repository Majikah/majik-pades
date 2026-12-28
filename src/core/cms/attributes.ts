import type { Asn1Codec } from "../asn1/codec.js";
import type { Asn1Value } from "../asn1/types.js";
import { CMS_OIDS, type CmsAttribute } from "./types.js";
import {
  compareDerValues,
  constructed,
  encodeObjectIdentifier,
  primitive,
  UNIVERSAL,
} from "./asn1-helpers.js";

/** Build the mandatory CMS content-type attribute for detached PDF content. */
export function createContentTypeAttribute(): CmsAttribute {
  return Object.freeze({
    oid: CMS_OIDS.attributeContentType,
    values: Object.freeze([
      primitive(UNIVERSAL.objectIdentifier, encodeObjectIdentifier(CMS_OIDS.contentTypeData)),
    ]),
  });
}

/** Bind the PDF ByteRange digest to the CMS message-digest signed attribute. */
export function createMessageDigestAttribute(documentDigest: Uint8Array): CmsAttribute {
  if (documentDigest.length === 0) throw new TypeError("CMS message-digest attribute cannot be empty.");
  return Object.freeze({
    oid: CMS_OIDS.attributeMessageDigest,
    values: Object.freeze([primitive(UNIVERSAL.octetString, documentDigest)]),
  });
}

/**
 * Create signing-certificate-v2 with the default SHA-256 hash algorithm omitted
 * as permitted by RFC 5035. The caller supplies the certificate hash computed
 * over the exact DER certificate bytes.
 */
export function createSigningCertificateV2Attribute(certificateHash: Uint8Array): CmsAttribute {
  if (certificateHash.length !== 32) {
    throw new RangeError("The default signingCertificateV2 SHA-256 certificate hash must be 32 bytes.");
  }
  const certId = constructed(UNIVERSAL.sequence, [
    primitive(UNIVERSAL.octetString, certificateHash),
  ]);
  const certificateIds = constructed(UNIVERSAL.sequence, [certId]);
  const signingCertificateV2 = constructed(UNIVERSAL.sequence, [certificateIds]);
  return Object.freeze({
    oid: CMS_OIDS.attributeSigningCertificateV2,
    values: Object.freeze([signingCertificateV2]),
  });
}

/** Convert an attribute to its DER Attribute SEQUENCE representation. */
export function cmsAttributeToAsn1(attribute: CmsAttribute): Asn1Value {
  if (attribute.values.length === 0) {
    throw new TypeError(`CMS attribute ${attribute.oid} must contain at least one value.`);
  }
  return constructed(UNIVERSAL.sequence, [
    primitive(UNIVERSAL.objectIdentifier, encodeObjectIdentifier(attribute.oid)),
    constructed(UNIVERSAL.set, attribute.values),
  ]);
}

/** Encode attributes as the universal DER SET OF used as the signature input. */
export function encodeSignedAttributesForSignature(
  attributes: readonly CmsAttribute[],
  codec: Asn1Codec,
): Uint8Array {
  if (attributes.length === 0) throw new TypeError("CMS signed attributes cannot be empty.");
  const values = attributes.map(cmsAttributeToAsn1).sort((left, right) =>
    compareDerValues(left, right, codec),
  );
  return codec.encodeDer(constructed(UNIVERSAL.set, values));
}

/** Encode attributes as the implicit [0] signedAttrs field in SignerInfo. */
export function signedAttributesToImplicitValue(
  attributes: readonly CmsAttribute[],
  codec: Asn1Codec,
): Asn1Value {
  if (attributes.length === 0) throw new TypeError("CMS signed attributes cannot be empty.");
  const values = attributes.map(cmsAttributeToAsn1).sort((left, right) =>
    compareDerValues(left, right, codec),
  );
  return Object.freeze({ tagClass: 2, tagNumber: 0, constructed: true, value: Object.freeze(values) });
}

/** Assemble the three mandatory PAdES/CAdES signed attributes. */
export function createPadesSignedAttributes(
  documentDigest: Uint8Array,
  certificateHash: Uint8Array,
): readonly CmsAttribute[] {
  return Object.freeze([
    createContentTypeAttribute(),
    createMessageDigestAttribute(documentDigest),
    createSigningCertificateV2Attribute(certificateHash),
  ]);
}
