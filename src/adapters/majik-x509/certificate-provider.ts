import {
  decodeBasicConstraints,
  decodeDerElement,
  decodeKeyUsage,
  decodeObjectIdentifier,
  encodeDerElement,
  encodeDistinguishedName,
  getConstructedChildren,
  getPrimitiveContent,
  parseCertificate as parseMajikX509Certificate,
} from "@majikah/majik-x509";
import type { DistinguishedName, X509Certificate } from "@majikah/majik-x509";
import type { CertificateProvider } from "../../core/certificate/certificate-provider.js";
import type { CertificateMetadata } from "../../core/certificate/types.js";
import { SECURITY_LIMITS } from "../../core/security/limits.js";

const OID_BASIC_CONSTRAINTS = "2.5.29.19";
const OID_KEY_USAGE = "2.5.29.15";
const OID_SUBJECT_KEY_IDENTIFIER = "2.5.29.14";
const OID_EXTENDED_KEY_USAGE = "2.5.29.37";

const NAME_LABELS: Readonly<Record<string, string>> = Object.freeze({
  "2.5.4.3": "CN", "2.5.4.4": "SN", "2.5.4.5": "serialNumber",
  "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.9": "street",
  "2.5.4.10": "O", "2.5.4.11": "OU",
  "1.2.840.113549.1.9.1": "emailAddress",
  "0.9.2342.19200300.100.1.25": "DC",
});

/**
 * MajikX509-backed certificate parser for PAdES signer inspection and key matching.
 *
 * MajikX509 owns DER/X.509 parsing and algorithm-aware certificate structures.
 * This adapter projects only metadata required by PAdES. It does not decide trust.
 */
export class MajikX509CertificateProvider implements CertificateProvider {
  /** Create an immutable adapter over the published MajikX509 parser. */
  constructor() {
    Object.freeze(this);
  }

  /**
   * Parse one bounded DER certificate through MajikX509 and project PAdES metadata.
   * @param certificate Complete DER-encoded X.509 certificate.
   * @returns Detached certificate facts used by PAdES signing and verification.
   */
  async inspect(certificate: Uint8Array): Promise<CertificateMetadata> {
    return projectCertificateMetadata(this.parseCertificate(certificate));
  }

  /**
   * Compare the certificate subject public-key bytes to a provider-owned key.
   * @param certificate Complete DER-encoded X.509 certificate.
   * @param publicKey Raw algorithm-specific public-key bytes.
   * @returns True only when the byte sequences match exactly.
   */
  async matchesPublicKey(
    certificate: Uint8Array,
    publicKey: Uint8Array,
  ): Promise<boolean> {
    if (!(publicKey instanceof Uint8Array) || publicKey.length === 0) {
      return false;
    }
    const parsed = this.parseCertificate(certificate);
    return equalBytes(parsed.subjectPublicKeyInfo.subjectPublicKey, publicKey);
  }

  /**
   * Parse and return MajikX509's certificate model.
   * @param certificate Complete DER-encoded X.509 certificate.
   * @returns Parsed certificate including exact signed TBSCertificate DER and SPKI.
   */
  parseCertificate(certificate: Uint8Array): X509Certificate {
    if (
      !(certificate instanceof Uint8Array) ||
      certificate.byteLength === 0 ||
      certificate.byteLength > SECURITY_LIMITS.maxX509CertificateBytes
    ) {
      throw new RangeError(
        "X.509 certificate must be non-empty and within the PAdES certificate byte limit.",
      );
    }
    return parseMajikX509Certificate(new Uint8Array(certificate));
  }
}

/**
 * Backwards-compatible name for the former local certificate provider.
 * @deprecated Use MajikX509CertificateProvider.
 */
export class NodeX509CertificateProvider extends MajikX509CertificateProvider {}

function projectCertificateMetadata(
  certificate: X509Certificate,
): CertificateMetadata {
  const extensions = certificate.extensions;
  const basicConstraints = findExtension(extensions, OID_BASIC_CONSTRAINTS);
  const keyUsage = findExtension(extensions, OID_KEY_USAGE);
  const subjectKeyIdentifier = findExtension(extensions, OID_SUBJECT_KEY_IDENTIFIER);
  const extendedKeyUsage = findExtension(extensions, OID_EXTENDED_KEY_USAGE);
  const parameters = certificate.subjectPublicKeyInfo.algorithm.parameters;

  return Object.freeze({
    subject: formatDistinguishedName(certificate.subject),
    issuer: formatDistinguishedName(certificate.issuer),
    serialNumber: bigintToUnsignedBytes(certificate.serialNumber),
    notBefore: new Date(certificate.notBefore.getTime()),
    notAfter: new Date(certificate.notAfter.getTime()),
    publicKeyAlgorithm: Object.freeze({
      oid: certificate.subjectPublicKeyInfo.algorithm.oid,
      ...(parameters === undefined ? {} : { parameters: encodeDerElement(parameters) }),
    }),
    publicKey: new Uint8Array(certificate.subjectPublicKeyInfo.subjectPublicKey),
    keyUsage: Object.freeze(
      keyUsage === undefined
        ? []
        : decodeKeyUsage(decodeDerElement(keyUsage.value)).map((usage) =>
            usage === "nonRepudiation" ? "contentCommitment" : usage,
          ),
    ),
    ...(basicConstraints === undefined
      ? {}
      : { isCa: decodeBasicConstraints(decodeDerElement(basicConstraints.value)).cA ?? false }),
    issuerNameDer: encodeDistinguishedName(certificate.issuer),
    subjectNameDer: encodeDistinguishedName(certificate.subject),
    ...(subjectKeyIdentifier === undefined
      ? {}
      : { subjectKeyIdentifier: decodeOctetString(subjectKeyIdentifier.value) }),
    ...(extendedKeyUsage === undefined
      ? {}
      : {
          extendedKeyUsage: Object.freeze(decodeExtendedKeyUsage(extendedKeyUsage.value)),
          extendedKeyUsageCritical: extendedKeyUsage.critical,
        }),
  });
}

function findExtension(
  extensions: X509Certificate["extensions"],
  oid: string,
): X509Certificate["extensions"][number] | undefined {
  return extensions.find((extension) => extension.oid === oid);
}

function decodeOctetString(value: Uint8Array): Uint8Array {
  return new Uint8Array(getPrimitiveContent(decodeDerElement(value), "universal", 4));
}

function decodeExtendedKeyUsage(value: Uint8Array): string[] {
  return getConstructedChildren(decodeDerElement(value), "universal", 16)
    .map((purpose) => decodeObjectIdentifier(purpose));
}

function formatDistinguishedName(name: DistinguishedName): string {
  return [...name]
    .reverse()
    .map((rdn) =>
      rdn
        .map((attribute) =>
          (NAME_LABELS[attribute.oid] ?? attribute.oid) +
          "=" + escapeDistinguishedNameValue(attribute.value),
        )
        .join("+"),
    )
    .join(", ");
}

function escapeDistinguishedNameValue(value: string): string {
  return value
    .replace(/\\/g, "\\\\")
    .replace(/,/g, "\\,")
    .replace(/\+/g, "\\+")
    .replace(/"/g, '\\"')
    .replace(/</g, "\\<")
    .replace(/>/g, "\\>")
    .replace(/;/g, "\\;")
    .replace(/^#/, "\\#")
    .replace(/^ | $/g, "\\ ");
}

function bigintToUnsignedBytes(value: bigint): Uint8Array {
  if (value <= 0n) throw new TypeError("X.509 certificate serialNumber must be positive.");
  let hexadecimal = value.toString(16);
  if (hexadecimal.length % 2 !== 0) hexadecimal = "0" + hexadecimal;
  const output = new Uint8Array(hexadecimal.length / 2);
  for (let index = 0; index < output.length; index += 1) {
    output[index] = Number.parseInt(hexadecimal.slice(index * 2, index * 2 + 2), 16);
  }
  return output;
}

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) {
    difference |= left[index]! ^ right[index]!;
  }
  return difference === 0;
}

Object.freeze(MajikX509CertificateProvider.prototype);
Object.freeze(MajikX509CertificateProvider);
Object.freeze(NodeX509CertificateProvider.prototype);
Object.freeze(NodeX509CertificateProvider);
