import { KEY_ALGORITHMS, MajikKey } from "@majikah/majik-key";
import type { KeyId } from "@majikah/majik-key";
import { MajikKeyAdapter } from "../../adapters/majik-key/key-provider.js";
import { SIGNATURE_HANDLER_REGISTRY } from "@majikah/majik-signature";
import { MajikSignatureAdapter } from "../../adapters/majik-signature/signer-provider.js";
import { ALGORITHM_IDENTIFIER_REGISTRY } from "../crypto/algorithm-registry.js";
import { isEligiblePAdESKeyAlgorithm } from "../crypto/capability-resolver.js";
import type { AlgorithmIdentifier } from "../crypto/algorithm-identifiers.js";
import { algorithmIdentifierMatches, copyAlgorithmIdentifier } from "../crypto/algorithm-identifiers.js";
import { DEFAULT_ASN1_LIMITS } from "../asn1/limits.js";
import { strictAsn1Codec } from "../asn1/strict-codec.js";
import {
  constructed,
  contextConstructed,
  encodeInteger,
  encodeObjectIdentifier,
  primitive,
  UNIVERSAL,
} from "../cms/asn1-helpers.js";
import { readPlainDataRecord } from "../security/untrusted-input.js";
import { SECURITY_LIMITS } from "../security/limits.js";
import { bytesToBase64 } from "../utils/base64.js";

/** Subject distinguished-name attributes for a PKCS#10 request. */
export interface PAdESCertificateRequestSubject {
  /** Required X.500 common name (CN). */
  readonly commonName: string;
  /** Organization name (O). */
  readonly organizationName?: string;
  /** Organizational unit (OU). */
  readonly organizationalUnitName?: string;
  /** Two-letter ISO 3166-1 alpha-2 country code (C). */
  readonly countryName?: string;
  /** State or province name (ST). */
  readonly stateOrProvinceName?: string;
  /** Locality or city name (L). */
  readonly localityName?: string;
  /** Optional email address attribute. */
  readonly emailAddress?: string;
  /** Optional X.500 serialNumber attribute. */
  readonly serialNumber?: string;
}

/** Options for creating one proof-of-possession PKCS#10 request from a Majik Key. */
export interface PAdESCertificateSigningRequestOptions {
  /** Majik Key signing slot to certify. */
  readonly keyId: KeyId;
  /** Requested certificate subject; the issuing CA controls the issuer name. */
  readonly subject: PAdESCertificateRequestSubject;
  /** Permit a registry-marked experimental key when a matching handler and mapping exist. */
  readonly allowExperimentalAlgorithms?: boolean;
}

/** A DER-encoded PKCS#10 request ready to submit to a certificate authority. */
export interface PAdESCertificateSigningRequest {
  /** Exact DER CertificationRequest bytes; save as the returned .csr.der filename. */
  readonly der: Uint8Array;
  /** PEM presentation of the same PKCS#10 request. */
  readonly pem: string;
  /** Suggested file name; it does not contain the account fingerprint. */
  readonly fileName: string;
  /** Permanent Majik Key algorithm identifier used for proof of possession. */
  readonly keyId: KeyId;
  /** Public-key signature algorithm used by the request. */
  readonly signatureAlgorithm: AlgorithmIdentifier;
  /** Detached subject-name snapshot included in CertificationRequestInfo. */
  readonly subject: PAdESCertificateRequestSubject;
}

interface DistinguishedNameField {
  readonly key: keyof PAdESCertificateRequestSubject;
  readonly oid: string;
  readonly tag: number;
  readonly encoding: "utf8" | "printable" | "ia5";
  readonly required?: boolean;
}

const SUBJECT_FIELDS: readonly DistinguishedNameField[] = Object.freeze([
  { key: "countryName", oid: "2.5.4.6", tag: 19, encoding: "printable" },
  { key: "stateOrProvinceName", oid: "2.5.4.8", tag: 12, encoding: "utf8" },
  { key: "localityName", oid: "2.5.4.7", tag: 12, encoding: "utf8" },
  { key: "organizationName", oid: "2.5.4.10", tag: 12, encoding: "utf8" },
  { key: "organizationalUnitName", oid: "2.5.4.11", tag: 12, encoding: "utf8" },
  { key: "commonName", oid: "2.5.4.3", tag: 12, encoding: "utf8", required: true },
  { key: "serialNumber", oid: "2.5.4.5", tag: 19, encoding: "printable" },
  { key: "emailAddress", oid: "1.2.840.113549.1.9.1", tag: 22, encoding: "ia5" },
]);

function readSubject(input: unknown): PAdESCertificateRequestSubject {
  const values = readPlainDataRecord(
    input,
    [
      "commonName",
      "organizationName",
      "organizationalUnitName",
      "countryName",
      "stateOrProvinceName",
      "localityName",
      "emailAddress",
      "serialNumber",
    ],
    "Certificate request subject",
  );
  const result: Partial<Record<keyof PAdESCertificateRequestSubject, string>> = {};

  for (const field of SUBJECT_FIELDS) {
    const raw = values[field.key];
    if (raw === undefined) {
      if (field.required) {
        throw new TypeError("Certificate request subject requires commonName.");
      }
      continue;
    }
    if (typeof raw !== "string") {
      throw new TypeError("Certificate request subject " + field.key + " must be a string.");
    }
    const normalized = raw.normalize("NFC");
    const bytes = new TextEncoder().encode(normalized);
    if (
      normalized.length === 0 ||
      normalized.trim().length === 0 ||
      bytes.length > SECURITY_LIMITS.maxPdfFieldTextLength ||
      /[\u0000-\u001f\u007f]/.test(normalized) ||
      new TextDecoder("utf-8", { fatal: true }).decode(bytes) !== normalized
    ) {
      throw new TypeError(
        "Certificate request subject " + field.key + " must be non-empty bounded text without control characters.",
      );
    }
    if (
      field.encoding === "printable" &&
      !/^[A-Za-z0-9 '()+,\-.\/:=?]+$/.test(normalized)
    ) {
      throw new TypeError(
        "Certificate request subject " + field.key + " contains characters outside ASN.1 PrintableString.",
      );
    }
    if (field.encoding === "ia5" && !/^[\x20-\x7e]+$/.test(normalized)) {
      throw new TypeError(
        "Certificate request subject " + field.key + " must contain ASCII IA5 characters.",
      );
    }
    if (field.key === "countryName" && !/^[A-Z]{2}$/.test(normalized)) {
      throw new TypeError("countryName must be an uppercase two-letter ISO 3166-1 alpha-2 code.");
    }
    result[field.key] = normalized;
  }

  const commonName = result.commonName;
  if (typeof commonName !== "string") {
    throw new TypeError("Certificate request subject requires commonName.");
  }
  return Object.freeze({ ...result, commonName });
}

function encodeAlgorithmIdentifier(identifier: AlgorithmIdentifier) {
  const fields = [
    primitive(
      UNIVERSAL.objectIdentifier,
      encodeObjectIdentifier(identifier.oid),
    ),
  ];
  if (identifier.parameters !== undefined) {
    fields.push(strictAsn1Codec.decodeDer(identifier.parameters, DEFAULT_ASN1_LIMITS));
  }
  return constructed(UNIVERSAL.sequence, fields);
}

function encodeSubjectName(subject: PAdESCertificateRequestSubject) {
  const rdns = SUBJECT_FIELDS.flatMap((field) => {
    const value = subject[field.key];
    if (value === undefined) return [];
    const stringBytes = field.encoding === "utf8"
      ? new TextEncoder().encode(value)
      : Uint8Array.from([...value].map((character) => character.charCodeAt(0)));
    const attribute = constructed(UNIVERSAL.sequence, [
      primitive(UNIVERSAL.objectIdentifier, encodeObjectIdentifier(field.oid)),
      primitive(field.tag, stringBytes),
    ]);
    return [constructed(UNIVERSAL.set, [attribute])];
  });
  return constructed(UNIVERSAL.sequence, rdns);
}

/** Request a critical digitalSignature KeyUsage from the issuing CA. */
function encodeCertificateRequestAttributes() {
  const keyUsageDer = strictAsn1Codec.encodeDer(
    primitive(UNIVERSAL.bitString, Uint8Array.of(7, 0x80)),
  );
  const keyUsageExtension = constructed(UNIVERSAL.sequence, [
    primitive(UNIVERSAL.objectIdentifier, encodeObjectIdentifier("2.5.29.15")),
    primitive(UNIVERSAL.boolean, Uint8Array.of(0xff)),
    primitive(UNIVERSAL.octetString, keyUsageDer),
  ]);
  const extensionRequest = constructed(UNIVERSAL.sequence, [
    primitive(
      UNIVERSAL.objectIdentifier,
      encodeObjectIdentifier("1.2.840.113549.1.9.14"),
    ),
    constructed(UNIVERSAL.set, [
      constructed(UNIVERSAL.sequence, [keyUsageExtension]),
    ]),
  ]);
  // PKCS#10 attributes are [0] IMPLICIT SET OF Attribute.
  return contextConstructed(0, [extensionRequest]);
}

function toPem(der: Uint8Array): string {
  const encoded = bytesToBase64(der);
  const lines = encoded.match(/.{1,64}/g) ?? [];
  return [
    "-----BEGIN CERTIFICATE REQUEST-----",
    ...lines,
    "-----END CERTIFICATE REQUEST-----",
    "",
  ].join("\n");
}

/**
 * Create a PKCS#10 certificate signing request with proof of possession.
 *
 * @remarks
 * Majik Key owns the subject private key, so the request is signed through its
 * scoped private-key callback. The CSR contains the subject DN and SPKI, not
 * an issuer DN, certificate serial number, validity period, or CA signature.
 * Those certificate fields are assigned by the CA that accepts the request.
 */
export async function createPAdESCertificateSigningRequest(
  account: MajikKey,
  rawOptions: PAdESCertificateSigningRequestOptions,
): Promise<PAdESCertificateSigningRequest> {
  if (!(account instanceof MajikKey)) {
    throw new TypeError("Certificate request generation requires a MajikKey account.");
  }
  if (account.isLocked) {
    throw new Error("MajikKey is locked. Unlock it before creating a certificate request.");
  }

  const options = readPlainDataRecord(
    rawOptions,
    ["keyId", "subject", "allowExperimentalAlgorithms"],
    "Certificate request options",
  );
  const keyId = options.keyId;
  if (typeof keyId !== "string") {
    throw new TypeError("A Majik Key signature keyId is required.");
  }
  if (
    options.allowExperimentalAlgorithms !== undefined &&
    typeof options.allowExperimentalAlgorithms !== "boolean"
  ) {
    throw new TypeError("allowExperimentalAlgorithms must be boolean.");
  }

  const definition = KEY_ALGORITHMS[keyId as KeyId];
  const allowExperimental = options.allowExperimentalAlgorithms === true;
  if (!isEligiblePAdESKeyAlgorithm(keyId, definition, allowExperimental)) {
    throw new TypeError("Majik Key algorithm is not an enabled signature key: " + keyId);
  }
  if (!account.hasKey(keyId as KeyId)) {
    throw new TypeError("MajikKey account does not contain the requested key: " + keyId);
  }

  const subject = readSubject(options.subject);
  const mapping = ALGORITHM_IDENTIFIER_REGISTRY.resolveForKey(keyId);
  if (!mapping || mapping.keyId !== keyId) {
    throw new TypeError("No CMS/X.509 SubjectPublicKeyInfo mapping exists for " + keyId);
  }

  const keyProvider = new MajikKeyAdapter(account);
  const keyReference = keyProvider.reference(keyId);
  const publicKey = await keyProvider.getPublicKey(keyReference);
  if (publicKey.length === 0) {
    throw new TypeError("MajikKey returned an empty public key for " + keyId);
  }

  const handler = SIGNATURE_HANDLER_REGISTRY.get(keyId);
  if (
    !handler ||
    handler.keyId !== keyId ||
    handler.standard !== definition.standard ||
    handler.status !== definition.status
  ) {
    throw new TypeError(
      "Majik Signature has no matching active handler for Majik Key algorithm " + keyId,
    );
  }

  const signatures = new MajikSignatureAdapter(keyProvider, ALGORITHM_IDENTIFIER_REGISTRY);
  const provider = signatures.require(keyId);
  const signatureAlgorithm = copyAlgorithmIdentifier(provider.algorithm);
  if (!algorithmIdentifierMatches(signatureAlgorithm, mapping.signatureAlgorithm)) {
    throw new TypeError("Majik Signature handler does not match the certificate request algorithm mapping.");
  }

  const subjectPublicKeyInfo = constructed(UNIVERSAL.sequence, [
    encodeAlgorithmIdentifier(mapping.subjectPublicKeyInfoAlgorithm),
    primitive(
      UNIVERSAL.bitString,
      (() => {
        const bits = new Uint8Array(publicKey.length + 1);
        bits.set(publicKey, 1);
        return bits;
      })(),
    ),
  ]);
  const certificationRequestInfo = constructed(UNIVERSAL.sequence, [
    primitive(UNIVERSAL.integer, encodeInteger(0)),
    encodeSubjectName(subject),
    subjectPublicKeyInfo,
    encodeCertificateRequestAttributes(),
  ]);
  const certificationRequestInfoDer = strictAsn1Codec.encodeDer(certificationRequestInfo);
  const signature = await provider.sign(certificationRequestInfoDer, keyReference);
  if (!(signature instanceof Uint8Array) || signature.length === 0) {
    throw new TypeError("Majik Signature returned an empty PKCS#10 proof-of-possession signature.");
  }

  const signatureBits = new Uint8Array(signature.length + 1);
  signatureBits.set(signature, 1);
  const request = constructed(UNIVERSAL.sequence, [
    certificationRequestInfo,
    encodeAlgorithmIdentifier(signatureAlgorithm),
    primitive(UNIVERSAL.bitString, signatureBits),
  ]);
  const der = strictAsn1Codec.encodeDer(request);
  if (der.length === 0 || der.length > SECURITY_LIMITS.maxX509CertificateBytes) {
    throw new RangeError("Generated PKCS#10 request exceeds the package DER byte ceiling.");
  }

  const fileToken = keyId.replace(/[^a-zA-Z0-9_-]/g, "-");
  return Object.freeze({
    der: new Uint8Array(der),
    pem: toPem(der),
    fileName: "majik-" + fileToken + ".csr.der",
    keyId: keyId as KeyId,
    signatureAlgorithm,
    subject,
  });
}
