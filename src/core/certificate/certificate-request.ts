import { KEY_ALGORITHMS, MajikKey } from "@majikah/majik-key";
import type { KeyId as MajikKeyId } from "@majikah/majik-key";
import {
  createCertificateSigningRequest as createMajikX509CertificateSigningRequest,
  encodeCertificationRequestPem,
  encodeKeyUsage,
} from "@majikah/majik-x509";
import type {
  DistinguishedName,
  DistinguishedNameStringType,
} from "@majikah/majik-x509";
import { SIGNATURE_HANDLER_REGISTRY } from "@majikah/majik-signature";
import { ALGORITHM_IDENTIFIER_REGISTRY } from "../crypto/algorithm-registry.js";
import { isEligiblePAdESKeyAlgorithm } from "../crypto/capability-resolver.js";
import type { AlgorithmIdentifier } from "../crypto/algorithm-identifiers.js";
import { copyAlgorithmIdentifier } from "../crypto/algorithm-identifiers.js";
import { readPlainDataRecord } from "../security/untrusted-input.js";
import { SECURITY_LIMITS } from "../security/limits.js";

/** Subject distinguished-name attributes accepted by the PAdES CSR convenience API. */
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
  readonly keyId: MajikKeyId;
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
  readonly keyId: MajikKeyId;
  /** Public-key signature algorithm used by the request. */
  readonly signatureAlgorithm: AlgorithmIdentifier;
  /** Detached subject-name snapshot included in CertificationRequestInfo. */
  readonly subject: PAdESCertificateRequestSubject;
}

interface DistinguishedNameField {
  readonly key: keyof PAdESCertificateRequestSubject;
  readonly oid: string;
  readonly encoding: "utf8" | "printable" | "ia5";
  readonly required?: boolean;
}

const SUBJECT_FIELDS: readonly DistinguishedNameField[] = Object.freeze([
  { key: "countryName", oid: "2.5.4.6", encoding: "printable" },
  { key: "stateOrProvinceName", oid: "2.5.4.8", encoding: "utf8" },
  { key: "localityName", oid: "2.5.4.7", encoding: "utf8" },
  { key: "organizationName", oid: "2.5.4.10", encoding: "utf8" },
  { key: "organizationalUnitName", oid: "2.5.4.11", encoding: "utf8" },
  { key: "commonName", oid: "2.5.4.3", encoding: "utf8", required: true },
  { key: "serialNumber", oid: "2.5.4.5", encoding: "printable" },
  { key: "emailAddress", oid: "1.2.840.113549.1.9.1", encoding: "ia5" },
]);

/**
 * Create a PKCS#10 request using MajikX509's standards-based encoder and
 * Majik Signature's raw-byte signing integration. Majik Key retains custody
 * of private material while MajikX509 owns the DER, SPKI and CSR structures.
 *
 * @param account Unlocked Majik Key account containing the requested signing key.
 * @param rawOptions Key, subject and explicit experimental-algorithm policy.
 * @returns DER and PEM CSR data ready for submission to a certificate authority.
 * @throws {TypeError | RangeError} When the key, subject, mapping or input is invalid.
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
  if (typeof keyId !== "string" || keyId.length === 0) {
    throw new TypeError("A recognized Majik Key signature keyId is required.");
  }
  if (
    options.allowExperimentalAlgorithms !== undefined &&
    typeof options.allowExperimentalAlgorithms !== "boolean"
  ) {
    throw new TypeError("allowExperimentalAlgorithms must be boolean.");
  }

  const definition = KEY_ALGORITHMS[keyId as MajikKeyId];
  const allowExperimental = options.allowExperimentalAlgorithms === true;
  if (!isEligiblePAdESKeyAlgorithm(keyId, definition, allowExperimental)) {
    throw new TypeError("Majik Key algorithm is not an enabled signature key: " + keyId);
  }
  if (!account.hasKey(keyId as MajikKeyId)) {
    throw new TypeError("MajikKey account does not contain the requested key: " + keyId);
  }

  const subject = readSubject(options.subject);
  const mapping = ALGORITHM_IDENTIFIER_REGISTRY.resolveForKey(keyId);
  const handler = SIGNATURE_HANDLER_REGISTRY.get(keyId);
  if (
    !mapping ||
    mapping.keyId !== keyId ||
    mapping.digestAlgorithms.length === 0 ||
    !handler ||
    handler.keyId !== keyId ||
    handler.standard !== definition.standard ||
    handler.status !== definition.status
  ) {
    throw new TypeError(
      "Majik Key, Majik Signature, and PAdES have no matching PKCS#10 signing capability for " +
        keyId,
    );
  }

  const der = await createMajikX509CertificateSigningRequest({
    key: account,
    keyId: keyId as MajikKeyId,
    subject: toDistinguishedName(subject),
    extensions: [
      Object.freeze({
        oid: "2.5.29.15",
        critical: true,
        value: encodeKeyUsage(["digitalSignature"]),
      }),
    ],
    ...(allowExperimental ? { allowExperimental: true } : {}),
  });

  if (
    !(der instanceof Uint8Array) ||
    der.length === 0 ||
    der.length > SECURITY_LIMITS.maxX509CertificateBytes
  ) {
    throw new RangeError("Generated PKCS#10 request exceeds the PAdES DER byte ceiling.");
  }

  const fileToken = keyId.replace(/[^a-zA-Z0-9_-]/g, "-");
  return Object.freeze({
    der: new Uint8Array(der),
    pem: encodeCertificationRequestPem(der),
    fileName: "majik-" + fileToken + ".csr.der",
    keyId: keyId as MajikKeyId,
    signatureAlgorithm: copyAlgorithmIdentifier(mapping.signatureAlgorithm),
    subject,
  });
}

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
      throw new TypeError(
        "Certificate request subject " + field.key + " must be a string.",
      );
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
        "Certificate request subject " +
          field.key +
          " must be non-empty bounded text without control characters.",
      );
    }
    if (
      field.encoding === "printable" &&
      !/^[A-Za-z0-9 '()+,\-.\/:=?]+$/.test(normalized)
    ) {
      throw new TypeError(
        "Certificate request subject " +
          field.key +
          " contains characters outside ASN.1 PrintableString.",
      );
    }
    if (field.encoding === "ia5" && !/^[\x20-\x7e]+$/.test(normalized)) {
      throw new TypeError(
        "Certificate request subject " + field.key + " must contain ASCII IA5 characters.",
      );
    }
    if (field.key === "countryName" && !/^[A-Z]{2}$/.test(normalized)) {
      throw new TypeError(
        "countryName must be an uppercase two-letter ISO 3166-1 alpha-2 code.",
      );
    }
    result[field.key] = normalized;
  }

  const commonName = result.commonName;
  if (typeof commonName !== "string") {
    throw new TypeError("Certificate request subject requires commonName.");
  }
  return Object.freeze({ ...result, commonName });
}

function toDistinguishedName(
  subject: PAdESCertificateRequestSubject,
): DistinguishedName {
  const relativeNames: DistinguishedName[number][] = [];
  for (const field of SUBJECT_FIELDS) {
    const value = subject[field.key];
    if (value === undefined) continue;
    const stringType: DistinguishedNameStringType =
      field.encoding === "utf8"
        ? "utf8String"
        : field.encoding === "printable"
          ? "printableString"
          : "ia5String";
    relativeNames.push([
      Object.freeze({
        oid: field.oid,
        value,
        stringType,
      }),
    ]);
  }
  return relativeNames;
}
