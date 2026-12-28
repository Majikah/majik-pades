import type { Asn1Value } from "../asn1/types.js";
import type {
  CmsAttribute,
  CmsSignedData,
  CmsStructureValidation,
  CmsSignerInfo,
} from "./types.js";
import { CMS_OIDS } from "./types.js";
import {
  decodeObjectIdentifier,
  expectConstructed,
  expectPrimitive,
  UNIVERSAL,
} from "./asn1-helpers.js";

/** Validate structural PAdES constraints that are independent of algorithm policy and trust. */
export function validatePadesCmsStructure(
  signedData: CmsSignedData,
): CmsStructureValidation {
  const diagnostics: { code: string; message: string }[] = [];
  if (![1, 3, 4, 5].includes(signedData.version)) {
    diagnostics.push({
      code: "CMS_VERSION",
      message:
        "CMS SignedData version must be one of the values defined by RFC 5652: 1, 3, 4, or 5.",
    });
  }
  if (signedData.encapContentInfo.contentType !== CMS_OIDS.contentTypeData) {
    diagnostics.push({
      code: "CMS_CONTENT_TYPE",
      message: "PAdES detached content must use id-data.",
    });
  }
  if (signedData.encapContentInfo.content !== undefined) {
    diagnostics.push({
      code: "CMS_NOT_DETACHED",
      message: "PAdES CMS content must be detached from the PDF ByteRange.",
    });
  }
  if (signedData.signerInfos.length !== 1) {
    diagnostics.push({
      code: "CMS_SIGNER_COUNT",
      message: "A PAdES PDF signature must contain exactly one SignerInfo.",
    });
  }
  if (signedData.digestAlgorithms.length === 0) {
    diagnostics.push({
      code: "CMS_DIGEST_SET_EMPTY",
      message: "CMS SignedData digestAlgorithms cannot be empty.",
    });
  } else if (signedData.digestAlgorithms.length !== 1) {
    diagnostics.push({
      code: "CMS_PADES_DIGEST_COUNT",
      message:
        "A PAdES signature with one SignerInfo must contain exactly one digest algorithm.",
    });
  }

  const signer =
    signedData.signerInfos.length === 1
      ? signedData.signerInfos[0]!
      : undefined;
  if (signer) validateSigner(signedData, signer, diagnostics);

  return Object.freeze({
    valid: diagnostics.length === 0,
    diagnostics: Object.freeze(diagnostics.map((item) => Object.freeze(item))),
  });
}

function validateSigner(
  signedData: CmsSignedData,
  signer: CmsSignerInfo,
  diagnostics: { code: string; message: string }[],
): void {
  const expectedSignerVersion =
    signer.signerIdentifier.kind === "subject-key-identifier" ? 3 : 1;
  if (signer.version !== expectedSignerVersion) {
    diagnostics.push({
      code: "CMS_SIGNER_VERSION",
      message: `SignerInfo version must be ${expectedSignerVersion} for the selected SignerIdentifier choice.`,
    });
  }
  if (signedData.version < expectedSignerVersion) {
    diagnostics.push({
      code: "CMS_SIGNED_DATA_VERSION",
      message:
        "SignedData version is lower than required by its SignerInfo identifier.",
    });
  }
  if (signer.signature.length === 0) {
    diagnostics.push({
      code: "CMS_SIGNATURE_EMPTY",
      message: "CMS SignerInfo signature OCTET STRING cannot be empty.",
    });
  }
  const digestPresent = signedData.digestAlgorithms.some(
    (algorithm) => algorithm.oid === signer.digestAlgorithm.oid,
  );
  if (!digestPresent) {
    diagnostics.push({
      code: "CMS_DIGEST_MISMATCH",
      message:
        "SignerInfo digestAlgorithm is absent from SignedData.digestAlgorithms.",
    });
  }

  const attributes = signer.signedAttributes ?? [];
  const seenAttributeOids = new Set<string>();
  for (const attribute of attributes) {
    if (seenAttributeOids.has(attribute.oid)) {
      diagnostics.push({
        code: "CMS_DUPLICATE_SIGNED_ATTRIBUTE",
        message: "CMS signedAttrs must not contain duplicate attribute types.",
      });
      break;
    }
    seenAttributeOids.add(attribute.oid);
  }
  requireExactlyOneAttribute(
    attributes,
    CMS_OIDS.attributeContentType,
    diagnostics,
  );
  requireExactlyOneAttribute(
    attributes,
    CMS_OIDS.attributeMessageDigest,
    diagnostics,
  );
  requireExactlyOneAttribute(
    attributes,
    CMS_OIDS.attributeSigningCertificateV2,
    diagnostics,
  );
  validateContentTypeAttribute(
    attributes,
    signedData.encapContentInfo.contentType,
    diagnostics,
  );
  validateMessageDigestAttribute(attributes, diagnostics);
  validateSigningCertificateV2Attribute(attributes, diagnostics);
}

function findSingleAttribute(
  attributes: readonly CmsAttribute[],
  oid: string,
): CmsAttribute | undefined {
  return attributes.find((attribute) => attribute.oid === oid);
}

function requireExactlyOneAttribute(
  attributes: readonly CmsAttribute[],
  oid: string,
  diagnostics: { code: string; message: string }[],
): void {
  const matching = attributes.filter((attribute) => attribute.oid === oid);
  const attribute = matching.length === 1 ? matching[0] : undefined;
  if (attribute === undefined || attribute.values.length !== 1) {
    diagnostics.push({
      code: `CMS_ATTRIBUTE_${oid}`,
      message: `CMS signed attributes must contain exactly one ${oid} attribute with one value.`,
    });
  }
}

function validateContentTypeAttribute(
  attributes: readonly CmsAttribute[],
  encapsulatedContentType: string,
  diagnostics: { code: string; message: string }[],
): void {
  const attribute = findSingleAttribute(
    attributes,
    CMS_OIDS.attributeContentType,
  );
  if (!attribute || attribute.values.length !== 1) return;
  try {
    const oidBytes = expectPrimitive(
      attribute.values[0]!,
      0,
      UNIVERSAL.objectIdentifier,
      "CMS contentType attribute OID",
    );
    if (decodeObjectIdentifier(oidBytes) !== encapsulatedContentType) {
      diagnostics.push({
        code: "CMS_CONTENT_TYPE_ATTRIBUTE",
        message:
          "Signed contentType attribute does not match EncapsulatedContentInfo.",
      });
    }
  } catch {
    diagnostics.push({
      code: "CMS_CONTENT_TYPE_ATTRIBUTE",
      message: "Signed contentType attribute has an invalid ASN.1 value.",
    });
  }
}

function validateMessageDigestAttribute(
  attributes: readonly CmsAttribute[],
  diagnostics: { code: string; message: string }[],
): void {
  const attribute = findSingleAttribute(
    attributes,
    CMS_OIDS.attributeMessageDigest,
  );
  if (!attribute || attribute.values.length !== 1) return;
  try {
    const digest = expectPrimitive(
      attribute.values[0]!,
      0,
      UNIVERSAL.octetString,
      "CMS messageDigest OCTET STRING",
    );
    if (digest.length === 0) {
      diagnostics.push({
        code: "CMS_MESSAGE_DIGEST_EMPTY",
        message: "CMS messageDigest must not be empty.",
      });
    }
  } catch {
    diagnostics.push({
      code: "CMS_MESSAGE_DIGEST_FORMAT",
      message: "CMS messageDigest attribute must contain one OCTET STRING.",
    });
  }
}

function validateSigningCertificateV2Attribute(
  attributes: readonly CmsAttribute[],
  diagnostics: { code: string; message: string }[],
): void {
  const attribute = findSingleAttribute(
    attributes,
    CMS_OIDS.attributeSigningCertificateV2,
  );
  if (!attribute || attribute.values.length !== 1) return;
  try {
    const signingCertificate = expectConstructed(
      attribute.values[0]!,
      0,
      UNIVERSAL.sequence,
      "SigningCertificateV2 SEQUENCE",
    );
    if (signingCertificate.length < 1 || signingCertificate.length > 2) {
      throw new TypeError("SigningCertificateV2 has an invalid field count.");
    }
    const certificates = expectConstructed(
      signingCertificate[0]!,
      0,
      UNIVERSAL.sequence,
      "SigningCertificateV2 certs SEQUENCE",
    );
    if (certificates.length === 0)
      throw new TypeError("SigningCertificateV2 certs cannot be empty.");
    for (const certIdValue of certificates) validateEssCertIdV2(certIdValue);
  } catch {
    diagnostics.push({
      code: "CMS_SIGNING_CERTIFICATE_V2_FORMAT",
      message:
        "signingCertificateV2 must identify at least one certificate using a valid ESSCertIDv2 value.",
    });
  }
}

function validateEssCertIdV2(value: Asn1Value): void {
  const fields = expectConstructed(
    value,
    0,
    UNIVERSAL.sequence,
    "ESSCertIDv2 SEQUENCE",
  );
  if (fields.length < 1 || fields.length > 3) {
    throw new TypeError("ESSCertIDv2 has an invalid field count.");
  }

  let certHashIndex = 0;
  if (
    fields[0]!.tagClass === 0 &&
    fields[0]!.tagNumber === UNIVERSAL.sequence
  ) {
    const algorithm = expectConstructed(
      fields[0]!,
      0,
      UNIVERSAL.sequence,
      "ESSCertIDv2 hash AlgorithmIdentifier",
    );
    if (algorithm.length < 1 || algorithm.length > 2) {
      throw new TypeError("ESSCertIDv2 hash AlgorithmIdentifier is invalid.");
    }
    const algorithmOid = decodeObjectIdentifier(
      expectPrimitive(
        algorithm[0]!,
        0,
        UNIVERSAL.objectIdentifier,
        "ESSCertIDv2 hash algorithm OID",
      ),
    );
    if (algorithmOid === CMS_OIDS.digestSha256) {
      throw new TypeError(
        "DER ESSCertIDv2 must omit the DEFAULT SHA-256 hashAlgorithm field.",
      );
    }
    throw new TypeError(
      "This PAdES implementation currently supports the default SHA-256 ESSCertIDv2 hash only.",
    );
  }

  const certHash = expectPrimitive(
    fields[certHashIndex]!,
    0,
    UNIVERSAL.octetString,
    "ESSCertIDv2 certHash OCTET STRING",
  );
  if (certHash.length !== 32) {
    throw new TypeError(
      "This PAdES implementation currently requires a 32-byte SHA-256 certificate hash.",
    );
  }

  const issuerSerial = fields[certHashIndex + 1];
  if (issuerSerial !== undefined) {
    const issuerSerialFields = expectConstructed(
      issuerSerial,
      0,
      UNIVERSAL.sequence,
      "ESSCertIDv2 IssuerSerial SEQUENCE",
    );
    if (issuerSerialFields.length !== 2) {
      throw new TypeError(
        "ESSCertIDv2 IssuerSerial must contain issuer GeneralNames and serialNumber.",
      );
    }
    const generalNames = expectConstructed(
      issuerSerialFields[0]!,
      0,
      UNIVERSAL.sequence,
      "ESSCertIDv2 issuer GeneralNames SEQUENCE",
    );
    if (generalNames.length === 0) {
      throw new TypeError("ESSCertIDv2 issuer GeneralNames cannot be empty.");
    }
    const serialNumber = expectPrimitive(
      issuerSerialFields[1]!,
      0,
      UNIVERSAL.integer,
      "ESSCertIDv2 issuer serialNumber INTEGER",
    );
    if (serialNumber.length === 0 || (serialNumber[0]! & 0x80) !== 0) {
      throw new TypeError(
        "ESSCertIDv2 issuer serialNumber must be a positive INTEGER.",
      );
    }
  }
}
