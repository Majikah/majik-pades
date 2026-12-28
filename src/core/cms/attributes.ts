import type { Asn1Codec } from "../asn1/codec.js";
import { SECURITY_LIMITS } from "../security/limits.js";
import type { Asn1Value } from "../asn1/types.js";
import {
  decodeObjectIdentifier,
  expectConstructed,
  expectPrimitive,
  UNIVERSAL,
} from "./asn1-helpers.js";
import { CMS_OIDS, type CmsAttribute } from "./types.js";
import {
  compareDerValues,
  constructed,
  encodeObjectIdentifier,
  primitive,
} from "./asn1-helpers.js";

/** Build the mandatory CMS content-type attribute for detached PDF content. */
export function createContentTypeAttribute(): CmsAttribute {
  return Object.freeze({
    oid: CMS_OIDS.attributeContentType,
    values: Object.freeze([
      primitive(
        UNIVERSAL.objectIdentifier,
        encodeObjectIdentifier(CMS_OIDS.contentTypeData),
      ),
    ]),
  });
}

/** Bind the PDF ByteRange digest to the CMS message-digest signed attribute. */
export function createMessageDigestAttribute(
  documentDigest: Uint8Array,
): CmsAttribute {
  if (documentDigest.length === 0)
    throw new TypeError("CMS message-digest attribute cannot be empty.");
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
export function createSigningCertificateV2Attribute(
  certificateHash: Uint8Array,
): CmsAttribute {
  if (certificateHash.length !== 32) {
    throw new RangeError(
      "The default signingCertificateV2 SHA-256 certificate hash must be 32 bytes.",
    );
  }
  const certId = constructed(UNIVERSAL.sequence, [
    primitive(UNIVERSAL.octetString, certificateHash),
  ]);
  const certificateIds = constructed(UNIVERSAL.sequence, [certId]);
  const signingCertificateV2 = constructed(UNIVERSAL.sequence, [
    certificateIds,
  ]);
  return Object.freeze({
    oid: CMS_OIDS.attributeSigningCertificateV2,
    values: Object.freeze([signingCertificateV2]),
  });
}

/** Convert an attribute to its DER Attribute SEQUENCE representation. */
export function cmsAttributeToAsn1(attribute: CmsAttribute): Asn1Value {
  if (
    !attribute ||
    typeof attribute.oid !== "string" ||
    !Array.isArray(attribute.values) ||
    attribute.values.length === 0 ||
    attribute.values.length > 256
  ) {
    throw new TypeError("CMS Attribute must have a valid OID and a bounded non-empty value array.");
  }
  if (attribute.values.length === 0) {
    throw new TypeError(
      `CMS attribute ${attribute.oid} must contain at least one value.`,
    );
  }
  return constructed(UNIVERSAL.sequence, [
    primitive(
      UNIVERSAL.objectIdentifier,
      encodeObjectIdentifier(attribute.oid),
    ),
    constructed(UNIVERSAL.set, attribute.values),
  ]);
}

/** Encode attributes as the universal DER SET OF used as the signature input. */
export function encodeSignedAttributesForSignature(
  attributes: readonly CmsAttribute[],
  codec: Asn1Codec,
): Uint8Array {
  if (attributes.length === 0)
    throw new TypeError("CMS signed attributes cannot be empty.");
  const values = attributes
    .map(cmsAttributeToAsn1)
    .sort((left, right) => compareDerValues(left, right, codec));
  return codec.encodeDer(constructed(UNIVERSAL.set, values));
}

/** Encode attributes as the implicit [0] signedAttrs field in SignerInfo. */
export function signedAttributesToImplicitValue(
  attributes: readonly CmsAttribute[],
  codec: Asn1Codec,
): Asn1Value {
  if (attributes.length === 0)
    throw new TypeError("CMS signed attributes cannot be empty.");
  const values = attributes
    .map(cmsAttributeToAsn1)
    .sort((left, right) => compareDerValues(left, right, codec));
  return Object.freeze({
    tagClass: 2,
    tagNumber: 0,
    constructed: true,
    value: Object.freeze(values),
  });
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

/** Read the single messageDigest attribute value after CMS structure validation. */
export function readMessageDigestAttribute(
  attributes: readonly CmsAttribute[],
): Uint8Array {
  const matches = attributes.filter(
    (attribute) => attribute.oid === CMS_OIDS.attributeMessageDigest,
  );
  const attribute = matches.length === 1 ? matches[0] : undefined;
  if (!attribute || attribute.values.length !== 1) {
    throw new TypeError(
      "CMS signed attributes must contain exactly one messageDigest value.",
    );
  }
  return new Uint8Array(
    expectPrimitive(
      attribute.values[0]!,
      0,
      UNIVERSAL.octetString,
      "CMS messageDigest OCTET STRING",
    ),
  );
}

/**
 * Read the first ESSCertIDv2 SHA-256 certificate hash.
 *
 * This PAdES implementation emits the RFC 5035 DEFAULT SHA-256 form, in which
 * hashAlgorithm is omitted. Other hash algorithms are rejected until they are
 * explicitly registered and implemented by the profile policy.
 */
export function readSigningCertificateV2Hash(
  attributes: readonly CmsAttribute[],
): Uint8Array {
  const matches = attributes.filter(
    (attribute) => attribute.oid === CMS_OIDS.attributeSigningCertificateV2,
  );
  const attribute = matches.length === 1 ? matches[0] : undefined;
  if (!attribute || attribute.values.length !== 1) {
    throw new TypeError(
      "CMS signed attributes must contain exactly one signingCertificateV2 value.",
    );
  }
  const signingCertificate = expectConstructed(
    attribute.values[0]!,
    0,
    UNIVERSAL.sequence,
    "SigningCertificateV2 SEQUENCE",
  );
  if (signingCertificate.length < 1) {
    throw new TypeError("SigningCertificateV2 must contain a certs SEQUENCE.");
  }
  const certificates = expectConstructed(
    signingCertificate[0]!,
    0,
    UNIVERSAL.sequence,
    "SigningCertificateV2 certs SEQUENCE",
  );
  const firstCertificate = certificates[0];
  if (!firstCertificate) {
    throw new TypeError(
      "SigningCertificateV2 must identify at least one certificate.",
    );
  }
  const certId = expectConstructed(
    firstCertificate,
    0,
    UNIVERSAL.sequence,
    "ESSCertIDv2 SEQUENCE",
  );
  if (certId.length < 1 || certId.length > 2) {
    throw new TypeError("ESSCertIDv2 has an invalid field count.");
  }
  const hashIndex = 0;
  if (
    certId[0]!.tagClass === 0 &&
    certId[0]!.tagNumber === UNIVERSAL.sequence
  ) {
    const algorithm = expectConstructed(
      certId[0]!,
      0,
      UNIVERSAL.sequence,
      "ESSCertIDv2 hash AlgorithmIdentifier",
    );
    if (algorithm.length < 1 || algorithm.length > 2) {
      throw new TypeError("ESSCertIDv2 hash AlgorithmIdentifier is malformed.");
    }
    const oid = decodeObjectIdentifier(
      expectPrimitive(
        algorithm[0]!,
        0,
        UNIVERSAL.objectIdentifier,
        "ESSCertIDv2 hash algorithm OID",
      ),
    );
    if (oid === CMS_OIDS.digestSha256) {
      throw new TypeError(
        "DER ESSCertIDv2 must omit the DEFAULT SHA-256 hashAlgorithm field.",
      );
    }
    throw new TypeError(
      "Only the default SHA-256 ESSCertIDv2 certificate hash is currently supported.",
    );
  }
  const hash = expectPrimitive(
    certId[hashIndex]!,
    0,
    UNIVERSAL.octetString,
    "ESSCertIDv2 certHash OCTET STRING",
  );
  if (hash.length !== 32) {
    throw new TypeError(
      "ESSCertIDv2 SHA-256 certHash must contain exactly 32 octets.",
    );
  }
  return new Uint8Array(hash);
}
