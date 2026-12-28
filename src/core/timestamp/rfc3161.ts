import { randomBytes } from "node:crypto";
import type { Asn1Codec } from "../asn1/codec.js";
import { DEFAULT_ASN1_LIMITS } from "../asn1/limits.js";
import { strictAsn1Codec } from "../asn1/strict-codec.js";
import type { Asn1Value } from "../asn1/types.js";
import {
  constructed,
  decodeObjectIdentifier,
  encodeInteger,
  encodeObjectIdentifier,
  expectConstructed,
  expectPrimitive,
  primitive,
  UNIVERSAL,
} from "../cms/asn1-helpers.js";
import { DIGEST_ALGORITHM_REGISTRY } from "../crypto/digest-registry.js";

/** RFC 3161 and CMS identifiers used by the timestamp protocol. */
export const RFC3161_OIDS = Object.freeze({
  contentTypeTstInfo: "1.2.840.113549.1.9.16.1.4",
  idKpTimeStamping: "1.3.6.1.5.5.7.3.8",
  signingCertificate: "1.2.840.113549.1.9.16.2.12",
  signingCertificateV2: "1.2.840.113549.1.9.16.2.47",
} as const);

/** Values used to construct a new RFC 3161 TimeStampReq. */
export interface TimeStampRequestInput {
  readonly digestAlgorithmOid: string;
  readonly messageImprint: Uint8Array;
  readonly policyOid?: string;
  readonly nonce?: Uint8Array;
}

/** Encoded RFC 3161 request and the values needed to correlate its response. */
export interface TimeStampRequest {
  readonly der: Uint8Array;
  readonly digestAlgorithmOid: string;
  readonly messageImprint: Uint8Array;
  readonly nonce: Uint8Array;
  readonly policyOid?: string;
}

/** Parsed TSTInfo fields from an RFC 3161 TimeStampToken. */
export interface TimeStampInfo {
  readonly policyOid: string;
  readonly digestAlgorithmOid: string;
  readonly messageImprint: Uint8Array;
  readonly serialNumber: Uint8Array;
  readonly generationTime: Date;
  readonly nonce?: Uint8Array;
  readonly tsaName?: Asn1Value;
}

function normalizeUnsignedInteger(value: Uint8Array, description: string): Uint8Array {
  if (!(value instanceof Uint8Array) || value.length === 0) {
    throw new TypeError(description + " must be a non-empty unsigned integer.");
  }
  let offset = 0;
  while (offset < value.length - 1 && value[offset] === 0) offset += 1;
  const normalized = new Uint8Array(value.subarray(offset));
  if (normalized.every((octet) => octet === 0)) {
    throw new TypeError(description + " must be greater than zero.");
  }
  return normalized;
}

function encodePositiveInteger(value: Uint8Array, description: string): Asn1Value {
  const normalized = normalizeUnsignedInteger(value, description);
  const encoded = (normalized[0]! & 0x80) === 0
    ? normalized
    : Uint8Array.from([0, ...normalized]);
  return primitive(UNIVERSAL.integer, encoded);
}

function decodePositiveInteger(
  value: Asn1Value,
  description: string,
  maxBytes = 20,
): Uint8Array {
  const encoded = expectPrimitive(value, 0, UNIVERSAL.integer, description);
  if (encoded.length === 0 || (encoded[0]! & 0x80) !== 0) {
    throw new TypeError(description + " must be a positive DER INTEGER.");
  }
  if (encoded.length > maxBytes + 1) {
    throw new RangeError(description + " exceeds the permitted " + maxBytes + "-octet magnitude.");
  }
  let offset = 0;
  while (offset < encoded.length - 1 && encoded[offset] === 0) offset += 1;
  const magnitude = new Uint8Array(encoded.subarray(offset));
  if (magnitude.length > maxBytes || magnitude.every((octet) => octet === 0)) {
    throw new RangeError(description + " is zero or exceeds its permitted size.");
  }
  return magnitude;
}

function decodeEnumerated(value: Asn1Value): number {
  const bytes = expectPrimitive(value, 0, 10, "RFC 3161 PKIStatus ENUMERATED");
  if (bytes.length !== 1 || bytes[0]! > 6) {
    throw new TypeError("RFC 3161 PKIStatus has an unsupported or malformed value.");
  }
  return bytes[0]!;
}

function decodeBoolean(value: Asn1Value, description: string): boolean {
  const bytes = expectPrimitive(value, 0, UNIVERSAL.boolean, description);
  if (bytes.length !== 1 || (bytes[0] !== 0 && bytes[0] !== 0xff)) {
    throw new TypeError(description + " must use the canonical DER TRUE or FALSE value.");
  }
  return bytes[0] === 0xff;
}

function validateMessageImprint(
  digestAlgorithmOid: string,
  messageImprint: Uint8Array,
): void {
  const digest = DIGEST_ALGORITHM_REGISTRY.require(digestAlgorithmOid);
  if (!(messageImprint instanceof Uint8Array) ||
      messageImprint.length !== digest.outputLength) {
    throw new RangeError(
      "RFC 3161 messageImprint length must be " + digest.outputLength +
      " octets for " + digest.name + ".",
    );
  }
}

/** Create a DER TimeStampReq with certReq=TRUE and a fresh 128-bit nonce by default. */
export function createTimeStampRequest(
  input: TimeStampRequestInput,
  codec: Asn1Codec = strictAsn1Codec,
): TimeStampRequest {
  validateMessageImprint(input.digestAlgorithmOid, input.messageImprint);
  if (input.policyOid !== undefined) {
    encodeObjectIdentifier(input.policyOid);
  }
  const nonce = input.nonce === undefined
    ? normalizeUnsignedInteger(new Uint8Array(randomBytes(16)), "RFC 3161 nonce")
    : normalizeUnsignedInteger(input.nonce, "RFC 3161 nonce");
  if (nonce.length < 8 || nonce.length > 20) {
    throw new RangeError("RFC 3161 nonce must contain between 8 and 20 significant octets.");
  }

  const imprint = constructed(UNIVERSAL.sequence, [
    constructed(UNIVERSAL.sequence, [
      primitive(UNIVERSAL.objectIdentifier, encodeObjectIdentifier(input.digestAlgorithmOid)),
    ]),
    primitive(UNIVERSAL.octetString, input.messageImprint),
  ]);
  const fields: Asn1Value[] = [
    primitive(UNIVERSAL.integer, encodeInteger(1)),
    imprint,
  ];
  if (input.policyOid !== undefined) {
    fields.push(primitive(UNIVERSAL.objectIdentifier, encodeObjectIdentifier(input.policyOid)));
  }
  fields.push(encodePositiveInteger(nonce, "RFC 3161 nonce"));
  fields.push(primitive(UNIVERSAL.boolean, Uint8Array.of(0xff)));

  const der = codec.encodeDer(constructed(UNIVERSAL.sequence, fields));
  return Object.freeze({
    der,
    digestAlgorithmOid: input.digestAlgorithmOid,
    messageImprint: new Uint8Array(input.messageImprint),
    nonce: new Uint8Array(nonce),
    ...(input.policyOid === undefined ? {} : { policyOid: input.policyOid }),
  });
}

/** Extract a successful DER TimeStampToken from a complete RFC 3161 TimeStampResp. */
export function extractTimeStampToken(
  responseDer: Uint8Array,
  codec: Asn1Codec = strictAsn1Codec,
): Uint8Array {
  if (!(responseDer instanceof Uint8Array) || responseDer.length === 0 ||
      responseDer.length > DEFAULT_ASN1_LIMITS.maxBytes) {
    throw new RangeError("RFC 3161 TimeStampResp must be a non-empty bounded DER value.");
  }
  const response = codec.decodeDer(responseDer, DEFAULT_ASN1_LIMITS);
  const responseFields = expectConstructed(
    response,
    0,
    UNIVERSAL.sequence,
    "RFC 3161 TimeStampResp SEQUENCE",
  );
  if (responseFields.length < 1 || responseFields.length > 2) {
    throw new TypeError("RFC 3161 TimeStampResp has an invalid field count.");
  }
  const statusFields = expectConstructed(
    responseFields[0]!,
    0,
    UNIVERSAL.sequence,
    "RFC 3161 PKIStatusInfo SEQUENCE",
  );
  if (statusFields.length < 1 || statusFields.length > 3) {
    throw new TypeError("RFC 3161 PKIStatusInfo has an invalid field count.");
  }
  const status = decodeEnumerated(statusFields[0]!);
  let statusFieldIndex = 1;
  let hasFailureInfo = false;
  if (statusFields[statusFieldIndex]?.tagClass === 0 &&
      statusFields[statusFieldIndex]?.tagNumber === UNIVERSAL.sequence) {
    const statusText = expectConstructed(
      statusFields[statusFieldIndex]!,
      0,
      UNIVERSAL.sequence,
      "RFC 3161 PKIFreeText SEQUENCE",
    );
    if (statusText.length === 0) {
      throw new TypeError("RFC 3161 PKIFreeText must not be empty.");
    }
    for (const item of statusText) {
      expectPrimitive(item, 0, 12, "RFC 3161 PKIFreeText UTF8String");
    }
    statusFieldIndex += 1;
  }
  if (statusFields[statusFieldIndex]?.tagClass === 0 &&
      statusFields[statusFieldIndex]?.tagNumber === UNIVERSAL.bitString) {
    expectPrimitive(
      statusFields[statusFieldIndex]!,
      0,
      UNIVERSAL.bitString,
      "RFC 3161 PKIFailureInfo BIT STRING",
    );
    hasFailureInfo = true;
    statusFieldIndex += 1;
  }
  if (statusFieldIndex !== statusFields.length) {
    throw new TypeError("RFC 3161 PKIStatusInfo contains unexpected fields.");
  }
  if (status !== 0 && status !== 1) {
    throw new TypeError("RFC 3161 TSA rejected the request with PKIStatus " + status + ".");
  }
  if (hasFailureInfo) {
    throw new TypeError("RFC 3161 granted response must not contain PKIFailureInfo.");
  }
  if (responseFields.length !== 2) {
    throw new TypeError("RFC 3161 granted response is missing its TimeStampToken.");
  }
  const token = responseFields[1]!;
  expectConstructed(token, 0, UNIVERSAL.sequence, "RFC 3161 TimeStampToken ContentInfo");
  return codec.encodeDer(token);
}

function parseMessageImprint(
  value: Asn1Value,
): { readonly digestAlgorithmOid: string; readonly messageImprint: Uint8Array } {
  const fields = expectConstructed(value, 0, UNIVERSAL.sequence, "RFC 3161 MessageImprint SEQUENCE");
  if (fields.length !== 2) {
    throw new TypeError("RFC 3161 MessageImprint must contain AlgorithmIdentifier and hashedMessage.");
  }
  const algorithm = expectConstructed(
    fields[0]!,
    0,
    UNIVERSAL.sequence,
    "RFC 3161 MessageImprint AlgorithmIdentifier",
  );
  if (algorithm.length < 1 || algorithm.length > 2) {
    throw new TypeError("RFC 3161 MessageImprint AlgorithmIdentifier is malformed.");
  }
  const digestAlgorithmOid = decodeObjectIdentifier(
    expectPrimitive(algorithm[0]!, 0, UNIVERSAL.objectIdentifier, "RFC 3161 digest algorithm OID"),
  );
  if (algorithm[1] !== undefined &&
      !(algorithm[1]!.tagClass === 0 && algorithm[1]!.tagNumber === UNIVERSAL.null &&
        !algorithm[1]!.constructed && algorithm[1]!.value instanceof Uint8Array &&
        algorithm[1]!.value.length === 0)) {
    throw new TypeError("RFC 3161 digest AlgorithmIdentifier parameters must be absent or NULL.");
  }
  const messageImprint = new Uint8Array(
    expectPrimitive(fields[1]!, 0, UNIVERSAL.octetString, "RFC 3161 hashedMessage OCTET STRING"),
  );
  validateMessageImprint(digestAlgorithmOid, messageImprint);
  return Object.freeze({ digestAlgorithmOid, messageImprint });
}

function parseGeneralizedTime(value: Asn1Value): Date {
  const bytes = expectPrimitive(value, 0, 24, "RFC 3161 genTime GeneralizedTime");
  const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  const match = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d{1,9}))?Z$/.exec(text);
  if (!match) {
    throw new TypeError("RFC 3161 genTime must be a DER UTC GeneralizedTime with seconds.");
  }
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  const fraction = match[7] ?? "";
  const milliseconds = Number((fraction + "000").slice(0, 3));
  const result = new Date(Date.UTC(year, month - 1, day, hour, minute, second, milliseconds));
  if (!Number.isFinite(result.getTime()) ||
      result.getUTCFullYear() !== year ||
      result.getUTCMonth() !== month - 1 ||
      result.getUTCDate() !== day ||
      result.getUTCHours() !== hour ||
      result.getUTCMinutes() !== minute ||
      result.getUTCSeconds() !== second) {
    throw new TypeError("RFC 3161 genTime contains an out-of-range date or time component.");
  }
  return result;
}

function validateAccuracy(value: Asn1Value): void {
  const fields = expectConstructed(value, 0, UNIVERSAL.sequence, "RFC 3161 Accuracy SEQUENCE");
  let previousOrder = 0;
  for (const field of fields) {
    const order = field.tagClass === 0 && field.tagNumber === UNIVERSAL.integer
      ? 1
      : field.tagClass === 2 && field.tagNumber === 0
        ? 2
        : field.tagClass === 2 && field.tagNumber === 1
          ? 3
          : 0;
    if (order === 0 || order <= previousOrder) {
      throw new TypeError("RFC 3161 Accuracy contains an unknown, duplicate, or out-of-order field.");
    }
    previousOrder = order;
    const bytes = expectPrimitive(
      field,
      field.tagClass,
      field.tagNumber,
      "RFC 3161 Accuracy INTEGER",
    );
    if (bytes.length === 0 || (bytes[0]! & 0x80) !== 0 || bytes.length > 4) {
      throw new TypeError("RFC 3161 Accuracy INTEGER is malformed or too large.");
    }
    let integer = 0;
    for (const byte of bytes) integer = integer * 256 + byte;
    if (order !== 1 && (integer < 1 || integer > 999)) {
      throw new RangeError("RFC 3161 Accuracy millis/micros must be between 1 and 999.");
    }
  }
}

function validateExtensions(value: Asn1Value): void {
  const extensions = expectConstructed(value, 2, 1, "RFC 3161 extensions [1] IMPLICIT");
  for (const extension of extensions) {
    const fields = expectConstructed(extension, 0, UNIVERSAL.sequence, "RFC 3161 Extension SEQUENCE");
    if (fields.length < 2 || fields.length > 3) {
      throw new TypeError("RFC 3161 Extension has an invalid field count.");
    }
    expectPrimitive(fields[0]!, 0, UNIVERSAL.objectIdentifier, "RFC 3161 Extension OID");
    const critical = fields.length === 3 ? decodeBoolean(fields[1]!, "RFC 3161 Extension critical BOOLEAN") : false;
    expectPrimitive(fields[fields.length - 1]!, 0, UNIVERSAL.octetString, "RFC 3161 Extension extnValue");
    if (critical) {
      throw new TypeError("Unsupported critical RFC 3161 TSTInfo extension.");
    }
  }
}

/** Parse and validate the DER-encoded TSTInfo payload embedded in a TimeStampToken. */
export function parseTimeStampInfo(
  tstInfoDer: Uint8Array,
  codec: Asn1Codec = strictAsn1Codec,
): TimeStampInfo {
  if (!(tstInfoDer instanceof Uint8Array) || tstInfoDer.length === 0 ||
      tstInfoDer.length > DEFAULT_ASN1_LIMITS.maxBytes) {
    throw new RangeError("RFC 3161 TSTInfo must be a non-empty bounded DER value.");
  }
  const root = codec.decodeDer(tstInfoDer, DEFAULT_ASN1_LIMITS);
  const fields = expectConstructed(root, 0, UNIVERSAL.sequence, "RFC 3161 TSTInfo SEQUENCE");
  if (fields.length < 5 || fields.length > 10) {
    throw new TypeError("RFC 3161 TSTInfo has an invalid field count.");
  }
  const version = decodePositiveInteger(fields[0]!, "RFC 3161 TSTInfo version", 1);
  if (version.length !== 1 || version[0] !== 1) {
    throw new TypeError("Only RFC 3161 TSTInfo version 1 is supported.");
  }
  const policyOid = decodeObjectIdentifier(
    expectPrimitive(fields[1]!, 0, UNIVERSAL.objectIdentifier, "RFC 3161 TSTInfo policy OID"),
  );
  const imprint = parseMessageImprint(fields[2]!);
  const serialNumber = decodePositiveInteger(fields[3]!, "RFC 3161 TSTInfo serialNumber", 20);
  const generationTime = parseGeneralizedTime(fields[4]!);

  let index = 5;
  let nonce: Uint8Array | undefined;
  let tsaName: Asn1Value | undefined;
  if (fields[index]?.tagClass === 0 &&
      fields[index]?.tagNumber === UNIVERSAL.sequence) {
    validateAccuracy(fields[index]!);
    index += 1;
  }
  if (fields[index]?.tagClass === 0 &&
      fields[index]?.tagNumber === UNIVERSAL.boolean) {
    decodeBoolean(fields[index]!, "RFC 3161 ordering BOOLEAN");
    index += 1;
  }
  if (fields[index]?.tagClass === 0 &&
      fields[index]?.tagNumber === UNIVERSAL.integer) {
    nonce = decodePositiveInteger(fields[index]!, "RFC 3161 nonce", 20);
    index += 1;
  }
  if (fields[index]?.tagClass === 2 && fields[index]?.tagNumber === 0) {
    const names = expectConstructed(fields[index]!, 2, 0, "RFC 3161 tsa [0] GeneralName wrapper");
    if (names.length !== 1) {
      throw new TypeError("RFC 3161 tsa wrapper must contain exactly one GeneralName.");
    }
    tsaName = names[0]!;
    index += 1;
  }
  if (fields[index]?.tagClass === 2 && fields[index]?.tagNumber === 1) {
    validateExtensions(fields[index]!);
    index += 1;
  }
  if (index !== fields.length) {
    throw new TypeError("RFC 3161 TSTInfo contains unknown or out-of-order fields.");
  }
  return Object.freeze({
    policyOid,
    digestAlgorithmOid: imprint.digestAlgorithmOid,
    messageImprint: imprint.messageImprint,
    serialNumber,
    generationTime,
    ...(nonce === undefined ? {} : { nonce }),
    ...(tsaName === undefined ? {} : { tsaName }),
  });
}

/** Decode a TimeStampInfo MessageImprint using the same strict algorithm policy as signing. */
export function validateTimeStampMessageImprint(
  digestAlgorithmOid: string,
  messageImprint: Uint8Array,
): void {
  validateMessageImprint(digestAlgorithmOid, messageImprint);
}
