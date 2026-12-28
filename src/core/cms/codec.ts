import type { Asn1Codec } from "../asn1/codec.js";
import { SECURITY_LIMITS } from "../security/limits.js";
import type { Asn1Limits, Asn1Value } from "../asn1/types.js";
import {
  constructed,
  contextConstructed,
  contextPrimitive,
  decodeInteger,
  decodeObjectIdentifier,
  encodeInteger,
  encodeObjectIdentifier,
  expectConstructed,
  expectOid,
  expectPrimitive,
  primitive,
  UNIVERSAL,
} from "./asn1-helpers.js";
import { cmsAttributeToAsn1 } from "./attributes.js";
import { CMS_OIDS } from "./types.js";
import type {
  CmsAlgorithmIdentifier,
  CmsAttribute,
  CmsEncapsulatedContentInfo,
  CmsSignedData,
  CmsSignerIdentifier,
  CmsSignerInfo,
} from "./types.js";

/** Conservative limits applied to all decoded CMS SignedData structures by default. */
export const DEFAULT_CMS_DECODE_LIMITS: Asn1Limits = Object.freeze({
  maxBytes: SECURITY_LIMITS.maxAsn1Bytes,
  maxDepth: SECURITY_LIMITS.maxAsn1Depth,
  maxNodes: SECURITY_LIMITS.maxAsn1Nodes,
  maxValueLength: SECURITY_LIMITS.maxAsn1Bytes,
});

function assertBoundedArray(
  value: unknown,
  name: string,
  maximum: number = SECURITY_LIMITS.maxCollectionItems,
): asserts value is readonly unknown[] {
  if (!Array.isArray(value) || value.length > maximum) {
    throw new RangeError("CMS " + name + " must be an array within the configured item limit.");
  }
}

function assertBoundedBytes(value: unknown, name: string): asserts value is Uint8Array {
  if (
    !(value instanceof Uint8Array) ||
    value.length === 0 ||
    value.length > SECURITY_LIMITS.maxAsn1Bytes
  ) {
    throw new RangeError("CMS " + name + " must be non-empty bytes within the ASN.1 byte ceiling.");
  }
}

function assertBoundedSigner(signer: CmsSignerInfo): void {
  assertBoundedBytes(signer.signature, "signature");
  if (signer.signedAttributes !== undefined) {
    assertBoundedArray(signer.signedAttributes, "signed attributes", 128);
    for (const attribute of signer.signedAttributes) {
      assertBoundedArray(attribute.values, "attribute values", 256);
    }
  }
  if (signer.unsignedAttributes !== undefined) {
    assertBoundedArray(signer.unsignedAttributes, "unsigned attributes", 128);
    for (const attribute of signer.unsignedAttributes) {
      assertBoundedArray(attribute.values, "attribute values", 256);
    }
  }
}

/** Encode one CMS AlgorithmIdentifier while preserving caller-supplied parameters. */
export function algorithmIdentifierToAsn1(
  algorithm: CmsAlgorithmIdentifier,
): Asn1Value {
  const fields: Asn1Value[] = [
    primitive(
      UNIVERSAL.objectIdentifier,
      encodeObjectIdentifier(algorithm.oid),
    ),
  ];
  if (algorithm.parameters !== undefined) fields.push(algorithm.parameters);
  return constructed(UNIVERSAL.sequence, fields);
}

/** Encode issuerAndSerialNumber or subjectKeyIdentifier exactly as defined by CMS. */
export function signerIdentifierToAsn1(
  identifier: CmsSignerIdentifier,
): Asn1Value {
  if (identifier.kind === "subject-key-identifier") {
    assertBoundedBytes(identifier.subjectKeyIdentifier, "subjectKeyIdentifier");
    if (identifier.subjectKeyIdentifier.length === 0) {
      throw new TypeError("CMS subjectKeyIdentifier cannot be empty.");
    }
    return contextPrimitive(0, identifier.subjectKeyIdentifier);
  }
  assertBoundedBytes(identifier.serialNumber, "signer serial number");
  if (identifier.serialNumber.length === 0) {
    throw new TypeError(
      "CMS issuerAndSerialNumber serial number cannot be empty.",
    );
  }
  return constructed(UNIVERSAL.sequence, [
    identifier.issuer,
    primitive(
      UNIVERSAL.integer,
      normalizePositiveInteger(identifier.serialNumber),
    ),
  ]);
}

/** Encode a CMS SignerInfo. Exactly one is enforced by the PAdES validator. */
export function signerInfoToAsn1(
  signer: CmsSignerInfo,
  codec: Asn1Codec,
): Asn1Value {
  const fields: Asn1Value[] = [
    primitive(UNIVERSAL.integer, encodeInteger(signer.version)),
    signerIdentifierToAsn1(signer.signerIdentifier),
    algorithmIdentifierToAsn1(signer.digestAlgorithm),
  ];
  if (signer.signedAttributes !== undefined) {
    fields.push({
      tagClass: 2,
      tagNumber: 0,
      constructed: true,
      value: Object.freeze(
        signer.signedAttributes
          .map(cmsAttributeToAsn1)
          .sort((left, right) => compareDer(codec, left, right)),
      ),
    });
  }
  fields.push(algorithmIdentifierToAsn1(signer.signatureAlgorithm));
  fields.push(primitive(UNIVERSAL.octetString, signer.signature));
  if (signer.unsignedAttributes !== undefined) {
    fields.push({
      tagClass: 2,
      tagNumber: 1,
      constructed: true,
      value: Object.freeze(
        signer.unsignedAttributes
          .map(cmsAttributeToAsn1)
          .sort((left, right) => compareDer(codec, left, right)),
      ),
    });
  }
  return constructed(UNIVERSAL.sequence, fields);
}

/** Encode CMS ContentInfo wrapping SignedData, including detached or encapsulated content. */
export function encodeCmsSignedData(
  data: CmsSignedData,
  codec: Asn1Codec,
): Uint8Array {
  if (!data || typeof data !== "object") {
    throw new TypeError("CMS SignedData must be an object.");
  }
  assertBoundedArray(data.digestAlgorithms, "digestAlgorithms", 32);
  assertBoundedArray(data.signerInfos, "signerInfos", 256);
  assertBoundedArray(data.certificates ?? [], "certificates");
  assertBoundedArray(data.revocationLists ?? [], "revocationLists");
  if (
    data.encapContentInfo.content !== undefined &&
    (!(data.encapContentInfo.content instanceof Uint8Array) ||
      data.encapContentInfo.content.length > SECURITY_LIMITS.maxAsn1Bytes)
  ) {
    throw new RangeError("CMS encapsulated content exceeds the ASN.1 byte ceiling.");
  }
  for (const signer of data.signerInfos) assertBoundedSigner(signer);
  if (data.signerInfos.length === 0)
    throw new TypeError("CMS SignedData must contain at least one SignerInfo.");
  const digestAlgorithms = data.digestAlgorithms
    .map(algorithmIdentifierToAsn1)
    .sort((left, right) => compareDer(codec, left, right));
  const contentFields: Asn1Value[] = [
    primitive(
      UNIVERSAL.objectIdentifier,
      encodeObjectIdentifier(data.encapContentInfo.contentType),
    ),
  ];
  if (data.encapContentInfo.content !== undefined) {
    contentFields.push(
      contextConstructed(0, [
        primitive(UNIVERSAL.octetString, data.encapContentInfo.content),
      ]),
    );
  }
  const signedDataFields: Asn1Value[] = [
    primitive(UNIVERSAL.integer, encodeInteger(data.version)),
    constructed(UNIVERSAL.set, digestAlgorithms),
    constructed(UNIVERSAL.sequence, contentFields),
  ];
  if (data.certificates !== undefined) {
    signedDataFields.push(
      contextConstructed(
        0,
        [...data.certificates].sort((left, right) =>
          compareDer(codec, left, right),
        ),
      ),
    );
  }
  if (data.revocationLists !== undefined) {
    signedDataFields.push(
      contextConstructed(
        1,
        [...data.revocationLists].sort((left, right) =>
          compareDer(codec, left, right),
        ),
      ),
    );
  }
  signedDataFields.push(
    constructed(
      UNIVERSAL.set,
      data.signerInfos
        .map((signer) => signerInfoToAsn1(signer, codec))
        .sort((left, right) => compareDer(codec, left, right)),
    ),
  );
  const signedData = constructed(UNIVERSAL.sequence, signedDataFields);
  const contentInfo = constructed(UNIVERSAL.sequence, [
    primitive(
      UNIVERSAL.objectIdentifier,
      encodeObjectIdentifier(CMS_OIDS.contentInfoSignedData),
    ),
    contextConstructed(0, [signedData]),
  ]);
  return codec.encodeDer(contentInfo);
}

/** Decode a DER ContentInfo wrapping CMS SignedData. */
export function decodeCmsSignedData(
  bytes: Uint8Array,
  codec: Asn1Codec,
  limits: Asn1Limits = DEFAULT_CMS_DECODE_LIMITS,
): CmsSignedData {
  if (!(bytes instanceof Uint8Array)) {
    throw new TypeError("CMS SignedData input must be a Uint8Array.");
  }
  if (bytes.length > limits.maxBytes) {
    throw new RangeError("CMS SignedData exceeds maxBytes.");
  }
  const root = codec.decodeDer(bytes, limits);
  const contentInfo = expectConstructed(
    root,
    0,
    UNIVERSAL.sequence,
    "CMS ContentInfo SEQUENCE",
  );
  if (
    contentInfo.length !== 2 ||
    expectOid(contentInfo[0]!, "CMS ContentInfo contentType") !==
      CMS_OIDS.contentInfoSignedData
  ) {
    throw new TypeError(
      "CMS ContentInfo does not contain the signedData content type.",
    );
  }
  const explicitSignedData = expectConstructed(
    contentInfo[1]!,
    2,
    0,
    "CMS SignedData [0] EXPLICIT wrapper",
  );
  if (explicitSignedData.length !== 1)
    throw new TypeError(
      "CMS ContentInfo SignedData wrapper must contain one value.",
    );
  const fields = expectConstructed(
    explicitSignedData[0]!,
    0,
    UNIVERSAL.sequence,
    "CMS SignedData SEQUENCE",
  );
  if (fields.length < 4)
    throw new TypeError("CMS SignedData is missing required fields.");
  const version = decodeInteger(fields[0]!);
  const digestAlgorithmValues = expectConstructed(
    fields[1]!,
    0,
    UNIVERSAL.set,
    "CMS digestAlgorithms SET",
  );
  assertCanonicalSetOrder(
    digestAlgorithmValues,
    codec,
    "CMS digestAlgorithms SET OF",
  );
  const digestAlgorithms = digestAlgorithmValues.map(decodeAlgorithmIdentifier);
  const encapContentInfo = decodeEncapsulatedContentInfo(fields[2]!);
  let index = 3;
  let certificates: readonly Asn1Value[] | undefined;
  let revocationLists: readonly Asn1Value[] | undefined;
  let previousOptionalTag = -1;
  while (index < fields.length - 1 && fields[index]!.tagClass === 2) {
    const optional = fields[index]!;
    if (optional.tagNumber !== 0 && optional.tagNumber !== 1) {
      throw new TypeError("CMS SignedData contains an unknown optional field.");
    }
    const optionalTag = optional.tagNumber;
    if (optionalTag <= previousOptionalTag) {
      throw new TypeError(
        "CMS SignedData optional fields are duplicated or out of ASN.1 sequence order.",
      );
    }
    previousOptionalTag = optionalTag;
    const values = expectContextChildren(optional, optionalTag);
    assertCanonicalSetOrder(values, codec, "SignedData optional SET OF");
    if (optionalTag === 0 && certificates === undefined) certificates = values;
    else if (optionalTag === 1 && revocationLists === undefined)
      revocationLists = values;
    else
      throw new TypeError(
        "CMS SignedData contains a duplicate optional field.",
      );
    index += 1;
  }
  if (index !== fields.length - 1)
    throw new TypeError("CMS SignedData has unexpected trailing fields.");
  const signerInfoValues = expectConstructed(
    fields[index]!,
    0,
    UNIVERSAL.set,
    "CMS signerInfos SET",
  );
  assertCanonicalSetOrder(signerInfoValues, codec, "CMS signerInfos SET OF");
  const signerInfos = signerInfoValues.map((signer) =>
    decodeSignerInfo(signer, codec),
  );
  return Object.freeze({
    version,
    digestAlgorithms: Object.freeze(digestAlgorithms),
    encapContentInfo,
    ...(certificates === undefined
      ? {}
      : { certificates: Object.freeze([...certificates]) }),
    ...(revocationLists === undefined
      ? {}
      : { revocationLists: Object.freeze([...revocationLists]) }),
    signerInfos: Object.freeze(signerInfos),
  });
}

/** Count SignerInfo entries in a padded PDF /Contents value. */
export function countCmsSignerInfos(
  paddedContents: Uint8Array,
  codec: Asn1Codec,
): number {
  const derLength = getDerElementLength(paddedContents);
  for (let index = derLength; index < paddedContents.length; index += 1) {
    if (paddedContents[index]! !== 0) {
      throw new TypeError(
        "CMS Contents padding must consist only of zero octets.",
      );
    }
  }
  const cms = decodeCmsSignedData(paddedContents.subarray(0, derLength), codec);
  return cms.signerInfos.length;
}

/** Locate the full DER length of the first TLV; trailing PDF zero-padding is excluded. */
export function getDerElementLength(bytes: Uint8Array): number {
  if (!(bytes instanceof Uint8Array) || bytes.length > SECURITY_LIMITS.maxAsn1Bytes) {
    throw new RangeError("CMS DER input must be Uint8Array data within the ASN.1 byte ceiling.");
  }
  if (bytes.length < 2) throw new TypeError("CMS DER value is truncated.");
  let offset = 1;
  const firstLength = bytes[offset++]!;
  let length: number;
  if (firstLength < 0x80) {
    length = firstLength;
  } else {
    const count = firstLength & 0x7f;
    if (
      count === 0 ||
      count > 6 ||
      offset + count > bytes.length ||
      bytes[offset]! === 0
    ) {
      throw new TypeError("CMS DER length is invalid.");
    }
    length = 0;
    for (let index = 0; index < count; index += 1) {
      length = length * 256 + bytes[offset++]!;
      if (!Number.isSafeInteger(length))
        throw new RangeError("CMS DER length exceeds the safe integer range.");
    }
    if (length < 0x80)
      throw new TypeError("CMS DER length is not minimally encoded.");
  }
  const total = offset + length;
  if (!Number.isSafeInteger(total) || total > bytes.length) {
    throw new TypeError("CMS DER element exceeds the PDF Contents bytes.");
  }
  return total;
}

function decodeAlgorithmIdentifier(value: Asn1Value): CmsAlgorithmIdentifier {
  const fields = expectConstructed(
    value,
    0,
    UNIVERSAL.sequence,
    "CMS AlgorithmIdentifier SEQUENCE",
  );
  if (fields.length < 1 || fields.length > 2)
    throw new TypeError("CMS AlgorithmIdentifier has an invalid field count.");
  return Object.freeze({
    oid: expectOid(fields[0]!, "CMS algorithm OID"),
    ...(fields.length === 2 ? { parameters: fields[1]! } : {}),
  });
}

function decodeEncapsulatedContentInfo(
  value: Asn1Value,
): CmsEncapsulatedContentInfo {
  const fields = expectConstructed(
    value,
    0,
    UNIVERSAL.sequence,
    "CMS EncapsulatedContentInfo SEQUENCE",
  );
  if (fields.length < 1 || fields.length > 2)
    throw new TypeError(
      "CMS EncapsulatedContentInfo has an invalid field count.",
    );
  let content: Uint8Array | undefined;
  if (fields.length === 2) {
    const explicit = expectConstructed(
      fields[1]!,
      2,
      0,
      "CMS eContent [0] EXPLICIT wrapper",
    );
    if (explicit.length !== 1)
      throw new TypeError("CMS eContent wrapper must contain one value.");
    content = expectPrimitive(
      explicit[0]!,
      0,
      UNIVERSAL.octetString,
      "CMS eContent OCTET STRING",
    );
  }
  return Object.freeze({
    contentType: expectOid(fields[0]!, "CMS eContentType"),
    ...(content === undefined ? {} : { content: new Uint8Array(content) }),
  });
}

function decodeSignerInfo(value: Asn1Value, codec: Asn1Codec): CmsSignerInfo {
  const fields = expectConstructed(
    value,
    0,
    UNIVERSAL.sequence,
    "CMS SignerInfo SEQUENCE",
  );
  if (fields.length < 5) throw new TypeError("CMS SignerInfo is incomplete.");
  let index = 0;
  const version = decodeInteger(fields[index++]!);
  const signerIdentifier = decodeSignerIdentifier(fields[index++]!);
  const digestAlgorithm = decodeAlgorithmIdentifier(fields[index++]!);
  let signedAttributes: readonly CmsAttribute[] | undefined;
  if (fields[index]?.tagClass === 2 && fields[index]?.tagNumber === 0) {
    signedAttributes = decodeAttributes(fields[index++]!, 0, codec);
  }
  if (index + 1 >= fields.length)
    throw new TypeError(
      "CMS SignerInfo is missing its signature algorithm or value.",
    );
  const signatureAlgorithm = decodeAlgorithmIdentifier(fields[index++]!);
  const signature = expectPrimitive(
    fields[index++]!,
    0,
    UNIVERSAL.octetString,
    "CMS SignerInfo signature OCTET STRING",
  );
  let unsignedAttributes: readonly CmsAttribute[] | undefined;
  if (index < fields.length) {
    if (
      index !== fields.length - 1 ||
      fields[index]!.tagClass !== 2 ||
      fields[index]!.tagNumber !== 1
    ) {
      throw new TypeError("CMS SignerInfo contains unexpected fields.");
    }
    unsignedAttributes = decodeAttributes(fields[index++]!, 1, codec);
  }
  if (index !== fields.length)
    throw new TypeError("CMS SignerInfo contains trailing fields.");
  if (version !== 1 && version !== 3)
    throw new TypeError("CMS SignerInfo version must be 1 or 3.");
  return Object.freeze({
    version,
    signerIdentifier,
    digestAlgorithm,
    ...(signedAttributes === undefined ? {} : { signedAttributes }),
    signatureAlgorithm,
    signature: new Uint8Array(signature),
    ...(unsignedAttributes === undefined ? {} : { unsignedAttributes }),
  });
}

function decodeSignerIdentifier(value: Asn1Value): CmsSignerIdentifier {
  if (value.tagClass === 0 && value.tagNumber === UNIVERSAL.sequence) {
    const fields = expectConstructed(
      value,
      0,
      UNIVERSAL.sequence,
      "CMS IssuerAndSerialNumber",
    );
    if (fields.length !== 2)
      throw new TypeError(
        "CMS IssuerAndSerialNumber must contain issuer and serial number.",
      );
    return Object.freeze({
      kind: "issuer-and-serial-number",
      issuer: fields[0]!,
      serialNumber: new Uint8Array(
        expectPrimitive(
          fields[1]!,
          0,
          UNIVERSAL.integer,
          "CMS signer serial INTEGER",
        ),
      ),
    });
  }
  if (value.tagClass === 2 && value.tagNumber === 0 && !value.constructed) {
    return Object.freeze({
      kind: "subject-key-identifier",
      subjectKeyIdentifier: new Uint8Array(
        expectPrimitive(value, 2, 0, "CMS subjectKeyIdentifier"),
      ),
    });
  }
  throw new TypeError("CMS SignerIdentifier uses an unsupported choice.");
}

function decodeAttributes(
  value: Asn1Value,
  expectedTagNumber: 0 | 1,
  codec: Asn1Codec,
): readonly CmsAttribute[] {
  const values = expectContextChildren(value, expectedTagNumber);
  assertCanonicalSetOrder(values, codec, "SignerInfo attribute SET OF");
  const attributes = values.map((entry): CmsAttribute => {
    const fields = expectConstructed(
      entry,
      0,
      UNIVERSAL.sequence,
      "CMS Attribute SEQUENCE",
    );
    if (fields.length !== 2)
      throw new TypeError("CMS Attribute must contain type and values.");
    return Object.freeze({
      oid: expectOid(fields[0]!, "CMS attribute OID"),
      values: Object.freeze([
        ...expectConstructed(
          fields[1]!,
          0,
          UNIVERSAL.set,
          "CMS attribute values SET",
        ),
      ]),
    });
  });
  return Object.freeze(attributes);
}

function normalizePositiveInteger(bytes: Uint8Array): Uint8Array {
  let first = 0;
  while (first < bytes.length - 1 && bytes[first]! === 0) first += 1;
  const magnitude = bytes.subarray(first);
  if ((magnitude[0]! & 0x80) === 0) return new Uint8Array(magnitude);
  const positive = new Uint8Array(magnitude.length + 1);
  positive.set(magnitude, 1);
  return positive;
}

function compareDer(
  codec: Asn1Codec,
  left: Asn1Value,
  right: Asn1Value,
): number {
  const leftBytes = codec.encodeDer(left);
  const rightBytes = codec.encodeDer(right);
  const length = Math.min(leftBytes.length, rightBytes.length);
  for (let index = 0; index < length; index += 1) {
    if (leftBytes[index]! !== rightBytes[index]!)
      return leftBytes[index]! - rightBytes[index]!;
  }
  return leftBytes.length - rightBytes.length;
}

function expectContextChildren(
  value: Asn1Value,
  tagNumber: 0 | 1,
): readonly Asn1Value[] {
  if (
    value.tagClass !== 2 ||
    value.tagNumber !== tagNumber ||
    !value.constructed ||
    !Array.isArray(value.value)
  ) {
    throw new TypeError(
      `Expected constructed context-specific [${tagNumber}].`,
    );
  }
  return value.value;
}

function assertCanonicalSetOrder(
  values: readonly Asn1Value[],
  codec: Asn1Codec,
  description: string,
): void {
  for (let index = 1; index < values.length; index += 1) {
    if (compareDer(codec, values[index - 1]!, values[index]!) > 0) {
      throw new TypeError(`${description} is not in canonical DER order.`);
    }
  }
}
