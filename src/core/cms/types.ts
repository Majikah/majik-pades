import type { Asn1Value } from "../asn1/types.js";

/** Common CMS attribute and ContentInfo object identifiers. */
export const CMS_OIDS = Object.freeze({
  contentInfoSignedData: "1.2.840.113549.1.7.2",
  contentTypeData: "1.2.840.113549.1.7.1",
  attributeContentType: "1.2.840.113549.1.9.3",
  attributeMessageDigest: "1.2.840.113549.1.9.4",
  attributeSigningCertificateV2: "1.2.840.113549.1.9.16.2.47",
  attributeSignatureTimeStampToken: "1.2.840.113549.1.9.16.2.14",
  digestSha256: "2.16.840.1.101.3.4.2.1",
} as const);

/** CMS AlgorithmIdentifier with parameters preserved as their original ASN.1 value. */
export interface CmsAlgorithmIdentifier {
  readonly oid: string;
  readonly parameters?: Asn1Value;
}

/** One CMS Attribute; values are the ASN.1 values inside its SET OF. */
export interface CmsAttribute {
  readonly oid: string;
  readonly values: readonly Asn1Value[];
}

/** Signer identifier choices defined by RFC 5652. */
export type CmsSignerIdentifier =
  | {
      readonly kind: "issuer-and-serial-number";
      readonly issuer: Asn1Value;
      readonly serialNumber: Uint8Array;
    }
  | {
      readonly kind: "subject-key-identifier";
      readonly subjectKeyIdentifier: Uint8Array;
    };

/** CMS SignerInfo, with signed and unsigned attributes kept as typed collections. */
export interface CmsSignerInfo {
  readonly version: 1 | 3;
  readonly signerIdentifier: CmsSignerIdentifier;
  readonly digestAlgorithm: CmsAlgorithmIdentifier;
  readonly signedAttributes?: readonly CmsAttribute[];
  readonly signatureAlgorithm: CmsAlgorithmIdentifier;
  readonly signature: Uint8Array;
  readonly unsignedAttributes?: readonly CmsAttribute[];
}

/** Detached or encapsulated CMS EncapsulatedContentInfo. */
export interface CmsEncapsulatedContentInfo {
  readonly contentType: string;
  readonly content?: Uint8Array;
}

/** Generic CMS SignedData container. PAdES profile validation is a separate gate. */
export interface CmsSignedData {
  readonly version: number;
  readonly digestAlgorithms: readonly CmsAlgorithmIdentifier[];
  readonly encapContentInfo: CmsEncapsulatedContentInfo;
  readonly certificates?: readonly Asn1Value[];
  readonly revocationLists?: readonly Asn1Value[];
  readonly signerInfos: readonly CmsSignerInfo[];
}

/** Structural and profile diagnostics for a decoded CMS SignedData value. */
export interface CmsValidationDiagnostic {
  readonly code: string;
  readonly message: string;
}

/** Result of validating CMS structure and the PAdES one-SignerInfo/attribute rules. */
export interface CmsStructureValidation {
  readonly valid: boolean;
  readonly diagnostics: readonly CmsValidationDiagnostic[];
}
