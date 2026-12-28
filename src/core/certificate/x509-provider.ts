import { X509Certificate } from "node:crypto";
import type { Asn1Codec } from "../asn1/codec.js";
import { strictAsn1Codec } from "../asn1/strict-codec.js";
import type { Asn1Limits, Asn1Value } from "../asn1/types.js";
import {
  decodeObjectIdentifier,
  expectConstructed,
  expectPrimitive,
  UNIVERSAL,
} from "../cms/asn1-helpers.js";
import type { CertificateProvider } from "./certificate-provider.js";
import type { CertificateMetadata } from "./types.js";
import { SECURITY_LIMITS } from "../security/limits.js";

const MAX_CERTIFICATE_BYTES = 1024 * 1024;
const CERTIFICATE_LIMITS: Asn1Limits = Object.freeze({
  maxBytes: MAX_CERTIFICATE_BYTES,
  maxDepth: 32,
  maxNodes: 20_000,
  maxValueLength: MAX_CERTIFICATE_BYTES,
});
const OID_BASIC_CONSTRAINTS = "2.5.29.19";
const OID_KEY_USAGE = "2.5.29.15";
const OID_SUBJECT_KEY_IDENTIFIER = "2.5.29.14";
const OID_EXTENDED_KEY_USAGE = "2.5.29.37";

interface ParsedCertificate {
  readonly metadata: CertificateMetadata;
  readonly certificateValue: Asn1Value;
}

/**
 * Node.js X.509 parser for signer-certificate inspection and key matching.
 *
 * This provider deliberately does not build trust paths, fetch intermediates,
 * evaluate revocation, or treat an embedded certificate as a trust anchor.
 */
export class NodeX509CertificateProvider implements CertificateProvider {
  readonly #codec: Asn1Codec;
  readonly #limits: Asn1Limits;

  /** @param codec Bounded DER codec. @param limits Certificate DER parsing limits. */
  constructor(
    codec: Asn1Codec = strictAsn1Codec,
    limits: Asn1Limits = CERTIFICATE_LIMITS,
  ) {
    this.#codec = snapshotCertificateCodec(codec);
    this.#limits = normalizeCertificateLimits(limits);
    Object.freeze(this);
  }

  /** Parse a DER X.509 certificate and return the identity facts needed by PAdES. */
  async inspect(certificate: Uint8Array): Promise<CertificateMetadata> {
    return this.#parse(certificate).metadata;
  }

  /** Compare the exact raw subject public key bytes with a provider-owned public key. */
  async matchesPublicKey(
    certificate: Uint8Array,
    publicKey: Uint8Array,
  ): Promise<boolean> {
    if (!(publicKey instanceof Uint8Array) || publicKey.length === 0)
      return false;
    const certificateKey = this.#parse(certificate).metadata.publicKey;
    return equalBytes(certificateKey, publicKey);
  }

  /** Parse a certificate into its ASN.1 value and stable metadata. */
  parseCertificate(certificate: Uint8Array): {
    readonly metadata: CertificateMetadata;
    readonly certificateValue: Asn1Value;
  } {
    return this.#parse(certificate);
  }

  #parse(certificate: Uint8Array): ParsedCertificate {
    if (
      !(certificate instanceof Uint8Array) ||
      certificate.length === 0 ||
      certificate.length > this.#limits.maxBytes
    ) {
      throw new RangeError(
        "X.509 certificate must be a non-empty DER value within maxBytes.",
      );
    }

    const certificateValue = this.#codec.decodeDer(certificate, this.#limits);
    let x509: X509Certificate;
    try {
      x509 = new X509Certificate(Buffer.from(certificate));
    } catch (error: unknown) {
      throw new TypeError("X.509 certificate could not be parsed by the platform verifier.", { cause: error });
    }
    const certificateFields = expectConstructed(
      certificateValue,
      0,
      UNIVERSAL.sequence,
      "X.509 Certificate SEQUENCE",
    );
    if (certificateFields.length !== 3) {
      throw new TypeError(
        "X.509 Certificate must contain TBSCertificate, signatureAlgorithm, and signatureValue.",
      );
    }

    const tbsFields = expectConstructed(
      certificateFields[0]!,
      0,
      UNIVERSAL.sequence,
      "X.509 TBSCertificate SEQUENCE",
    );
    let offset = 0;
    if (tbsFields[0]?.tagClass === 2 && tbsFields[0]?.tagNumber === 0) {
      const version = expectConstructed(
        tbsFields[0],
        2,
        0,
        "X.509 version [0] EXPLICIT wrapper",
      );
      if (version.length !== 1) {
        throw new TypeError("X.509 version wrapper must contain one INTEGER.");
      }
      offset = 1;
    }
    if (tbsFields.length < offset + 6) {
      throw new TypeError("X.509 TBSCertificate is missing required fields.");
    }

    const serialNode = tbsFields[offset]!;
    const serialBytes = expectPrimitive(
      serialNode,
      0,
      UNIVERSAL.integer,
      "X.509 certificate serialNumber INTEGER",
    );
    const serialNumber = normalizePositiveInteger(serialBytes);
    const subjectPublicKeyInfo = tbsFields[offset + 5]!;

    const spkiFields = expectConstructed(
      subjectPublicKeyInfo,
      0,
      UNIVERSAL.sequence,
      "X.509 SubjectPublicKeyInfo SEQUENCE",
    );
    if (spkiFields.length !== 2) {
      throw new TypeError(
        "X.509 SubjectPublicKeyInfo must contain an algorithm and subjectPublicKey.",
      );
    }
    const algorithmFields = expectConstructed(
      spkiFields[0]!,
      0,
      UNIVERSAL.sequence,
      "X.509 SubjectPublicKeyInfo AlgorithmIdentifier",
    );
    if (algorithmFields.length < 1 || algorithmFields.length > 2) {
      throw new TypeError(
        "X.509 SubjectPublicKeyInfo AlgorithmIdentifier has an invalid field count.",
      );
    }
    const publicKeyAlgorithm = Object.freeze({
      oid: decodeObjectIdentifier(
        expectPrimitive(
          algorithmFields[0]!,
          0,
          UNIVERSAL.objectIdentifier,
          "X.509 subject public-key algorithm OID",
        ),
      ),
      ...(algorithmFields[1] === undefined
        ? {}
        : { parameters: this.#codec.encodeDer(algorithmFields[1]) }),
    });

    const bitString = expectPrimitive(
      spkiFields[1]!,
      0,
      UNIVERSAL.bitString,
      "X.509 subjectPublicKey BIT STRING",
    );
    if (bitString.length < 2 || bitString[0] !== 0) {
      throw new TypeError(
        "X.509 subjectPublicKey must be a non-empty octet-aligned BIT STRING.",
      );
    }
    const publicKey = new Uint8Array(bitString.subarray(1));
    const extensions = this.#readExtensions(tbsFields);
    const notBefore = new Date(x509.validFromDate.getTime());
    const notAfter = new Date(x509.validToDate.getTime());
    if (
      !Number.isFinite(notBefore.getTime()) ||
      !Number.isFinite(notAfter.getTime()) ||
      notAfter.getTime() <= notBefore.getTime()
    ) {
      throw new TypeError("X.509 certificate validity period is invalid.");
    }

    const metadata: CertificateMetadata = Object.freeze({
      subject: x509.subject,
      issuer: x509.issuer,
      serialNumber,
      notBefore,
      notAfter,
      publicKeyAlgorithm,
      publicKey,
      keyUsage: Object.freeze(extensions.keyUsage),
      ...(extensions.isCa === undefined ? {} : { isCa: extensions.isCa }),
      issuerNameDer: this.#codec.encodeDer(tbsFields[offset + 2]!),
      subjectNameDer: this.#codec.encodeDer(tbsFields[offset + 4]!),
      ...(extensions.extendedKeyUsage === undefined
        ? {}
        : { extendedKeyUsage: Object.freeze(extensions.extendedKeyUsage) }),
      ...(extensions.extendedKeyUsageCritical === undefined
        ? {}
        : { extendedKeyUsageCritical: extensions.extendedKeyUsageCritical }),
      ...(extensions.subjectKeyIdentifier === undefined
        ? {}
        : {
            subjectKeyIdentifier: new Uint8Array(
              extensions.subjectKeyIdentifier,
            ),
          }),
    });

    return Object.freeze({ metadata, certificateValue });
  }

  #readExtensions(tbsFields: readonly Asn1Value[]): {
    readonly keyUsage: string[];
    readonly subjectKeyIdentifier?: Uint8Array;
    readonly isCa?: boolean;
    readonly extendedKeyUsage?: string[];
    readonly extendedKeyUsageCritical?: boolean;
  } {
    const extensionWrapper = tbsFields.find(
      (value) => value.tagClass === 2 && value.tagNumber === 3,
    );
    if (!extensionWrapper) return { keyUsage: [] };

    const explicit = expectConstructed(
      extensionWrapper,
      2,
      3,
      "X.509 extensions [3] EXPLICIT wrapper",
    );
    if (explicit.length !== 1) {
      throw new TypeError(
        "X.509 extensions wrapper must contain one SEQUENCE.",
      );
    }
    const extensionValues = expectConstructed(
      explicit[0]!,
      0,
      UNIVERSAL.sequence,
      "X.509 Extensions SEQUENCE",
    );
    if (extensionValues.length > 256) {
      throw new RangeError("X.509 certificate extension count exceeds the supported limit.");
    }
    const seenExtensionOids = new Set<string>();
    const keyUsage: string[] = [];
    let subjectKeyIdentifier: Uint8Array | undefined;
    let isCa: boolean | undefined;
    let extendedKeyUsage: string[] | undefined;
    let extendedKeyUsageCritical: boolean | undefined;

    for (const extensionValue of extensionValues) {
      const fields = expectConstructed(
        extensionValue,
        0,
        UNIVERSAL.sequence,
        "X.509 Extension SEQUENCE",
      );
      if (fields.length < 2 || fields.length > 3) {
        throw new TypeError(
          "X.509 Extension must contain an OID, optional critical flag, and extnValue.",
        );
      }
      const oid = decodeObjectIdentifier(
        expectPrimitive(
          fields[0]!,
          0,
          UNIVERSAL.objectIdentifier,
          "X.509 extension OID",
        ),
      );
      if (seenExtensionOids.has(oid)) {
        throw new TypeError("X.509 certificate contains a duplicate extension OID.");
      }
      seenExtensionOids.add(oid);
      const critical =
        fields.length === 3 ? decodeDerBoolean(fields[1]!) : false;
      const extnValue = expectPrimitive(
        fields[fields.length - 1]!,
        0,
        UNIVERSAL.octetString,
        "X.509 extension extnValue OCTET STRING",
      );

      if (oid === OID_BASIC_CONSTRAINTS) {
        const basicConstraintsValue = this.#codec.decodeDer(
          extnValue,
          this.#limits,
        );
        const basicConstraints = expectConstructed(
          basicConstraintsValue,
          0,
          UNIVERSAL.sequence,
          "X.509 BasicConstraints SEQUENCE",
        );
        if (basicConstraints.length > 2) {
          throw new TypeError("X.509 BasicConstraints has too many fields.");
        }
        let ca = false;
        let index = 0;
        if (
          basicConstraints[0]?.tagClass === 0 &&
          basicConstraints[0]?.tagNumber === UNIVERSAL.boolean
        ) {
          ca = decodeDerBoolean(basicConstraints[0]!);
          index = 1;
        }
        if (basicConstraints[index] !== undefined) {
          if (
            !ca ||
            basicConstraints[index]!.tagClass !== 0 ||
            basicConstraints[index]!.tagNumber !== UNIVERSAL.integer
          ) {
            throw new TypeError(
              "X.509 BasicConstraints pathLenConstraint requires cA=TRUE and an INTEGER.",
            );
          }
          expectPrimitive(
            basicConstraints[index]!,
            0,
            UNIVERSAL.integer,
            "X.509 BasicConstraints pathLenConstraint INTEGER",
          );
        }
        isCa = ca;
      } else if (oid === OID_KEY_USAGE) {
        const usageValue = this.#codec.decodeDer(extnValue, this.#limits);
        const usageBits = expectPrimitive(
          usageValue,
          0,
          UNIVERSAL.bitString,
          "X.509 KeyUsage BIT STRING",
        );
        if (usageBits.length < 2 || usageBits.length > 3 || usageBits[0]! > 7) {
          throw new TypeError(
            "X.509 KeyUsage BIT STRING is malformed or exceeds the nine defined bits.",
          );
        }
        const unusedBits = usageBits[0]!;
        const finalOctet = usageBits[usageBits.length - 1]!;
        if (unusedBits > 0 && (finalOctet & ((1 << unusedBits) - 1)) !== 0) {
          throw new TypeError(
            "X.509 KeyUsage BIT STRING has non-zero unused bits.",
          );
        }
        const names = [
          "digitalSignature",
          "contentCommitment",
          "keyEncipherment",
          "dataEncipherment",
          "keyAgreement",
          "keyCertSign",
          "cRLSign",
          "encipherOnly",
          "decipherOnly",
        ] as const;
        for (let bit = 0; bit < names.length; bit += 1) {
          const octet = usageBits[1 + Math.floor(bit / 8)];
          if (octet !== undefined && (octet & (0x80 >> (bit % 8))) !== 0) {
            keyUsage.push(names[bit]!);
          }
        }
      } else if (oid === OID_SUBJECT_KEY_IDENTIFIER) {
        const skiValue = this.#codec.decodeDer(extnValue, this.#limits);
        const ski = expectPrimitive(
          skiValue,
          0,
          UNIVERSAL.octetString,
          "X.509 SubjectKeyIdentifier OCTET STRING",
        );
        if (ski.length === 0) {
          throw new TypeError("X.509 SubjectKeyIdentifier cannot be empty.");
        }
        subjectKeyIdentifier = new Uint8Array(ski);
      } else if (oid === OID_EXTENDED_KEY_USAGE) {
        const ekuValue = this.#codec.decodeDer(extnValue, this.#limits);
        const purposes = expectConstructed(
          ekuValue,
          0,
          UNIVERSAL.sequence,
          "X.509 ExtendedKeyUsage SEQUENCE",
        );
        if (purposes.length === 0) {
          throw new TypeError(
            "X.509 ExtendedKeyUsage must contain at least one purpose OID.",
          );
        }
        extendedKeyUsage = purposes.map((purpose) =>
          decodeObjectIdentifier(
            expectPrimitive(
              purpose,
              0,
              UNIVERSAL.objectIdentifier,
              "X.509 ExtendedKeyUsage purpose OID",
            ),
          ),
        );
        extendedKeyUsageCritical = critical;
      } else if (critical) {
        throw new TypeError(
          "Unsupported critical X.509 certificate extension: " + oid,
        );
      }
    }

    return {
      keyUsage,
      ...(subjectKeyIdentifier === undefined ? {} : { subjectKeyIdentifier }),
      ...(isCa === undefined ? {} : { isCa }),
      ...(extendedKeyUsage === undefined ? {} : { extendedKeyUsage }),
      ...(extendedKeyUsageCritical === undefined
        ? {}
        : { extendedKeyUsageCritical }),
    };
  }
}

function decodeDerBoolean(value: Asn1Value): boolean {
  const bytes = expectPrimitive(
    value,
    0,
    UNIVERSAL.boolean,
    "X.509 extension BOOLEAN",
  );
  if (bytes.length !== 1 || (bytes[0] !== 0x00 && bytes[0] !== 0xff)) {
    throw new TypeError("X.509 DER BOOLEAN must be one octet of 00 or FF.");
  }
  return bytes[0] === 0xff;
}

function normalizePositiveInteger(value: Uint8Array): Uint8Array {
  if (value.length === 0 || (value[0]! & 0x80) !== 0) {
    throw new TypeError(
      "X.509 certificate serialNumber must be a positive INTEGER.",
    );
  }
  let offset = 0;
  while (offset < value.length - 1 && value[offset] === 0) offset += 1;
  const normalized = value.subarray(offset);
  if (normalized.every((octet) => octet === 0)) {
    throw new TypeError(
      "X.509 certificate serialNumber must be greater than zero.",
    );
  }
  return new Uint8Array(normalized);
}

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) {
    difference |= left[index]! ^ right[index]!;
  }
  return difference === 0;
}


function readCertificateDataMethod<T extends (...args: never[]) => unknown>(
  input: object,
  key: string,
): T {
  let current: object | null = input;
  let depth = 0;
  try {
    while (current !== null && depth < 16) {
      const descriptor = Object.getOwnPropertyDescriptor(current, key);
      if (descriptor) {
        if (!("value" in descriptor) || typeof descriptor.value !== "function") {
          throw new TypeError("X.509 ASN.1 codec " + key + " must be a data method.");
        }
        return (descriptor.value as T).bind(input) as T;
      }
      current = Object.getPrototypeOf(current) as object | null;
      depth += 1;
    }
  } catch (error: unknown) {
    if (error instanceof TypeError && error.message.includes("data method")) throw error;
    throw new TypeError("X.509 ASN.1 codec method could not be inspected safely.", { cause: error });
  }
  throw new TypeError("X.509 ASN.1 codec is missing method " + key + ".");
}

function snapshotCertificateCodec(input: Asn1Codec): Asn1Codec {
  if (typeof input !== "object" || input === null) {
    throw new TypeError("X.509 parsing requires an ASN.1 codec.");
  }
  const encodeRaw = readCertificateDataMethod<Asn1Codec["encodeDer"]>(input, "encodeDer");
  const decodeDerRaw = readCertificateDataMethod<Asn1Codec["decodeDer"]>(input, "decodeDer");
  const decodeBerRaw = readCertificateDataMethod<Asn1Codec["decodeBer"]>(input, "decodeBer");
  return Object.freeze({
    encodeDer(value: Asn1Value): Uint8Array {
      const encoded = encodeRaw(value);
      if (!(encoded instanceof Uint8Array) || encoded.length === 0 || encoded.length > MAX_CERTIFICATE_BYTES) {
        throw new RangeError("X.509 ASN.1 codec output exceeds the certificate byte limit.");
      }
      return new Uint8Array(encoded);
    },
    decodeDer(bytes: Uint8Array, limits: Asn1Limits): Asn1Value {
      if (!(bytes instanceof Uint8Array) || bytes.length === 0 || bytes.length > MAX_CERTIFICATE_BYTES) {
        throw new RangeError("X.509 ASN.1 DER input exceeds the certificate byte limit.");
      }
      return decodeDerRaw(new Uint8Array(bytes), normalizeCertificateLimits(limits));
    },
    decodeBer(bytes: Uint8Array, limits: Asn1Limits): Asn1Value {
      if (!(bytes instanceof Uint8Array) || bytes.length === 0 || bytes.length > MAX_CERTIFICATE_BYTES) {
        throw new RangeError("X.509 ASN.1 BER input exceeds the certificate byte limit.");
      }
      return decodeBerRaw(new Uint8Array(bytes), normalizeCertificateLimits(limits));
    },
  });
}

function normalizeCertificateLimits(input: Asn1Limits): Asn1Limits {
  if (typeof input !== "object" || input === null || Array.isArray(input)) {
    throw new TypeError("X.509 parsing limits must be a plain data record.");
  }
  let prototype: object | null;
  let descriptors: PropertyDescriptorMap;
  try {
    prototype = Object.getPrototypeOf(input) as object | null;
    descriptors = Object.getOwnPropertyDescriptors(input);
  } catch (error: unknown) {
    throw new TypeError("X.509 parsing limits could not be inspected safely.", { cause: error });
  }
  if (prototype !== Object.prototype && prototype !== null) {
    throw new TypeError("X.509 parsing limits must be a plain object.");
  }
  const allowed = ["maxBytes", "maxDepth", "maxNodes", "maxValueLength"] as const;
  const values: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
  for (const key of Reflect.ownKeys(descriptors)) {
    if (typeof key !== "string" || !allowed.includes(key as (typeof allowed)[number])) {
      throw new TypeError("X.509 parsing limits contain an unsupported property.");
    }
    const descriptor = descriptors[key];
    if (!descriptor || !("value" in descriptor)) {
      throw new TypeError("X.509 parsing limits must not contain accessors.");
    }
    values[key] = descriptor.value;
  }
  const hardMaximums: Readonly<Record<keyof Asn1Limits, number>> = Object.freeze({
    maxBytes: MAX_CERTIFICATE_BYTES,
    maxDepth: SECURITY_LIMITS.maxAsn1Depth,
    maxNodes: SECURITY_LIMITS.maxAsn1Nodes,
    maxValueLength: MAX_CERTIFICATE_BYTES,
  });
  const result: Asn1Limits = {
    maxBytes: values.maxBytes as number,
    maxDepth: values.maxDepth as number,
    maxNodes: values.maxNodes as number,
    maxValueLength: values.maxValueLength as number,
  };
  for (const key of allowed) {
    const value = result[key];
    if (!Number.isSafeInteger(value) || value <= 0 || value > hardMaximums[key]) {
      throw new RangeError("X.509 parsing limit " + key + " must be positive and not exceed " + hardMaximums[key] + ".");
    }
  }
  return Object.freeze(result);
}
// Prevent runtime replacement of X.509 parsing and key-matching methods.
Object.freeze(NodeX509CertificateProvider.prototype);
Object.freeze(NodeX509CertificateProvider);
