import type { Asn1Codec } from "./codec.js";
import { DEFAULT_ASN1_LIMITS } from "./limits.js";
import { SECURITY_LIMITS } from "../security/limits.js";
import type { Asn1Limits, Asn1Value } from "./types.js";

type EncodingMode = "der" | "ber";

function isAsn1Children(
  value: Asn1Value["value"],
): value is readonly Asn1Value[] {
  return Array.isArray(value);
}

function assertLimits(limits: Asn1Limits): void {
  const entries: readonly [keyof Asn1Limits, number][] = [
    ["maxBytes", limits.maxBytes],
    ["maxDepth", limits.maxDepth],
    ["maxNodes", limits.maxNodes],
    ["maxValueLength", limits.maxValueLength],
  ];
  for (const [name, value] of entries) {
    const maximum = name === "maxDepth"
      ? SECURITY_LIMITS.maxAsn1Depth
      : name === "maxNodes"
        ? SECURITY_LIMITS.maxAsn1Nodes
        : SECURITY_LIMITS.maxAsn1Bytes;
    if (!Number.isSafeInteger(value) || value <= 0 || value > maximum) {
      throw new RangeError(
        `ASN.1 limit ${name} must be a positive safe integer not exceeding ${maximum}.`,
      );
    }
  }
}

function compareBytes(left: Uint8Array, right: Uint8Array): number {
  const length = Math.min(left.length, right.length);
  for (let index = 0; index < length; index += 1) {
    if (left[index]! !== right[index]!) return left[index]! - right[index]!;
  }
  return left.length - right.length;
}

function concatenate(
  parts: readonly Uint8Array[],
  totalLength: number,
): Uint8Array {
  const output = new Uint8Array(totalLength);
  let offset = 0;
  for (const part of parts) {
    output.set(part, offset);
    offset += part.length;
  }
  return output;
}

function encodeTag(
  tagClass: number,
  constructed: boolean,
  tagNumber: number,
): Uint8Array {
  if (!Number.isInteger(tagClass) || tagClass < 0 || tagClass > 3) {
    throw new TypeError("ASN.1 tagClass must be 0, 1, 2, or 3.");
  }
  if (!Number.isSafeInteger(tagNumber) || tagNumber < 0) {
    throw new RangeError(
      "ASN.1 tagNumber must be a non-negative safe integer.",
    );
  }
  const prefix = (tagClass << 6) | (constructed ? 0x20 : 0);
  if (tagNumber < 31) return Uint8Array.of(prefix | tagNumber);

  const groups: number[] = [];
  let remaining = tagNumber;
  do {
    groups.unshift(remaining % 128);
    remaining = Math.floor(remaining / 128);
  } while (remaining > 0);
  for (let index = 0; index < groups.length - 1; index += 1) {
    groups[index] = groups[index]! | 0x80;
  }
  return Uint8Array.from([prefix | 0x1f, ...groups]);
}

function encodeLength(length: number): Uint8Array {
  if (!Number.isSafeInteger(length) || length < 0) {
    throw new RangeError(
      "ASN.1 content length must be a non-negative safe integer.",
    );
  }
  if (length < 0x80) return Uint8Array.of(length);
  const octets: number[] = [];
  let remaining = length;
  while (remaining > 0) {
    octets.unshift(remaining & 0xff);
    remaining = Math.floor(remaining / 256);
  }
  return Uint8Array.from([0x80 | octets.length, ...octets]);
}

function validateObjectIdentifier(bytes: Uint8Array): void {
  if (bytes.length === 0)
    throw new TypeError("ASN.1 OBJECT IDENTIFIER cannot be empty.");
  let atArcStart = true;
  for (let index = 0; index < bytes.length; index += 1) {
    const octet = bytes[index]!;
    if (atArcStart && octet === 0x80) {
      throw new TypeError(
        "ASN.1 OBJECT IDENTIFIER contains a non-minimal base-128 arc.",
      );
    }
    atArcStart = (octet & 0x80) === 0;
  }
  if (!atArcStart)
    throw new TypeError(
      "ASN.1 OBJECT IDENTIFIER has a truncated base-128 arc.",
    );
}

function validateDerConstruction(
  tagClass: number,
  tagNumber: number,
  constructed: boolean,
): void {
  if (tagClass !== 0) return;
  const constructedOnly =
    tagNumber === 8 ||
    tagNumber === 11 ||
    tagNumber === 16 ||
    tagNumber === 17 ||
    tagNumber === 29;
  if (constructedOnly && !constructed) {
    throw new TypeError(
      "DER EXTERNAL, EMBEDDED PDV, SEQUENCE, SET, and CHARACTER STRING values must be constructed.",
    );
  }
  if (!constructedOnly && constructed) {
    throw new TypeError(
      "DER universal values other than constructed-only types must be primitive.",
    );
  }
}

function validatePrimitiveDer(tagNumber: number, bytes: Uint8Array): void {
  switch (tagNumber) {
    case 1:
      if (bytes.length !== 1 || (bytes[0]! !== 0x00 && bytes[0]! !== 0xff)) {
        throw new TypeError("DER BOOLEAN must contain exactly 00 or FF.");
      }
      break;
    case 2:
    case 10:
      if (bytes.length === 0)
        throw new TypeError("DER INTEGER/ENUMERATED cannot be empty.");
      if (bytes.length > 1) {
        const first = bytes[0]!;
        const second = bytes[1]!;
        if (
          (first === 0x00 && (second & 0x80) === 0) ||
          (first === 0xff && (second & 0x80) !== 0)
        ) {
          throw new TypeError(
            "DER INTEGER/ENUMERATED contains a redundant sign octet.",
          );
        }
      }
      break;
    case 3: {
      if (bytes.length === 0)
        throw new TypeError("DER BIT STRING must contain an unused-bit count.");
      const unused = bytes[0]!;
      if (unused > 7 || (bytes.length === 1 && unused !== 0)) {
        throw new TypeError("DER BIT STRING has an invalid unused-bit count.");
      }
      if (
        bytes.length > 1 &&
        unused > 0 &&
        (bytes[bytes.length - 1]! & ((1 << unused) - 1)) !== 0
      ) {
        throw new TypeError("DER BIT STRING has non-zero padding bits.");
      }
      break;
    }
    case 5:
      if (bytes.length !== 0)
        throw new TypeError("DER NULL must have an empty value.");
      break;
    case 6:
      validateObjectIdentifier(bytes);
      break;
  }
}

function encodeValue(
  value: Asn1Value,
  depth: number,
  nodes: { count: number },
  limits: Asn1Limits,
): Uint8Array {
  if (depth > limits.maxDepth)
    throw new RangeError("ASN.1 encoding exceeded maxDepth.");
  nodes.count += 1;
  if (nodes.count > limits.maxNodes)
    throw new RangeError("ASN.1 encoding exceeded maxNodes.");

  if (typeof value !== "object" || value === null) {
    throw new TypeError("ASN.1 value must be an object.");
  }
  const children = isAsn1Children(value.value) ? value.value : undefined;
  if (value.constructed !== (children !== undefined)) {
    throw new TypeError("ASN.1 constructed flag and value shape do not match.");
  }
  if (value.tagClass === 0 && value.tagNumber === 0) {
    throw new TypeError("End-of-contents is not a standalone DER value.");
  }
  validateDerConstruction(value.tagClass, value.tagNumber, value.constructed);

  let content: Uint8Array;
  if (children) {
    const encodedChildren: Uint8Array[] = [];
    let contentLength = 0;
    for (const child of children) {
      const encodedChild = encodeValue(child, depth + 1, nodes, limits);
      contentLength += encodedChild.length;
      if (
        !Number.isSafeInteger(contentLength) ||
        contentLength > limits.maxValueLength ||
        contentLength > limits.maxBytes
      ) {
        throw new RangeError(
          "ASN.1 constructed value exceeded its encoded size limit.",
        );
      }
      encodedChildren.push(encodedChild);
    }
    if (value.tagClass === 0 && value.tagNumber === 17) {
      encodedChildren.sort(compareBytes);
    }
    content = concatenate(encodedChildren, contentLength);
  } else {
    if (!(value.value instanceof Uint8Array)) {
      throw new TypeError("ASN.1 primitive value must be a Uint8Array.");
    }
    const primitive = value.value;
    if (primitive.length > limits.maxValueLength) {
      throw new RangeError("ASN.1 primitive value exceeded maxValueLength.");
    }
    if (value.tagClass === 0) validatePrimitiveDer(value.tagNumber, primitive);
    content = new Uint8Array(primitive);
  }

  const tag = encodeTag(value.tagClass, value.constructed, value.tagNumber);
  const length = encodeLength(content.length);
  const totalLength = tag.length + length.length + content.length;
  if (totalLength > limits.maxBytes)
    throw new RangeError("ASN.1 encoding exceeded maxBytes.");
  return concatenate([tag, length, content], totalLength);
}

interface ParseState {
  offset: number;
  nodes: number;
}

function isEndOfContents(
  bytes: Uint8Array,
  offset: number,
  end: number,
): boolean {
  return offset + 1 < end && bytes[offset]! === 0 && bytes[offset + 1]! === 0;
}

function parseValue(
  bytes: Uint8Array,
  state: ParseState,
  end: number,
  depth: number,
  mode: EncodingMode,
  limits: Asn1Limits,
): Asn1Value {
  if (depth > limits.maxDepth)
    throw new RangeError("ASN.1 decoding exceeded maxDepth.");
  state.nodes += 1;
  if (state.nodes > limits.maxNodes)
    throw new RangeError("ASN.1 decoding exceeded maxNodes.");
  if (state.offset >= end)
    throw new TypeError("Unexpected end of ASN.1 input.");

  const firstTagOctet = bytes[state.offset++]!;
  const tagClass = firstTagOctet >>> 6;
  const constructed = (firstTagOctet & 0x20) !== 0;
  let tagNumber = firstTagOctet & 0x1f;

  if (tagNumber === 0x1f) {
    tagNumber = 0;
    let firstGroup = true;
    let terminated = false;
    while (state.offset < end) {
      const octet = bytes[state.offset++]!;
      if (firstGroup && (octet & 0x7f) === 0) {
        throw new TypeError(
          "ASN.1 high-tag-number form is not minimally encoded.",
        );
      }
      firstGroup = false;
      if (
        tagNumber > Math.floor((Number.MAX_SAFE_INTEGER - (octet & 0x7f)) / 128)
      ) {
        throw new RangeError(
          "ASN.1 tag number exceeds the safe integer range.",
        );
      }
      tagNumber = tagNumber * 128 + (octet & 0x7f);
      if ((octet & 0x80) === 0) {
        terminated = true;
        break;
      }
    }
    if (!terminated || tagNumber < 31) {
      throw new TypeError(
        "ASN.1 high-tag-number form is truncated or non-minimal.",
      );
    }
  }

  if (state.offset >= end) throw new TypeError("ASN.1 length is missing.");
  const firstLengthOctet = bytes[state.offset++]!;
  let contentLength: number | undefined;
  if (firstLengthOctet < 0x80) {
    contentLength = firstLengthOctet;
  } else if (firstLengthOctet === 0x80) {
    if (mode === "der" || !constructed) {
      throw new TypeError(
        "Indefinite length is permitted only for constructed BER values.",
      );
    }
  } else {
    const octetCount = firstLengthOctet & 0x7f;
    if (
      octetCount === 0x7f ||
      octetCount > 6 ||
      state.offset + octetCount > end
    ) {
      throw new TypeError(
        "ASN.1 length uses an invalid or unsupported long form.",
      );
    }
    if (bytes[state.offset]! === 0) {
      throw new TypeError("ASN.1 length has a redundant leading zero.");
    }
    let length = 0;
    for (let index = 0; index < octetCount; index += 1) {
      const octet = bytes[state.offset++]!;
      if (length > Math.floor((Number.MAX_SAFE_INTEGER - octet) / 256)) {
        throw new RangeError("ASN.1 length exceeds the safe integer range.");
      }
      length = length * 256 + octet;
    }
    if (mode === "der" && length < 0x80) {
      throw new TypeError("DER length is not minimally encoded.");
    }
    contentLength = length;
  }

  if (tagClass === 0 && tagNumber === 0) {
    throw new TypeError("Unexpected ASN.1 end-of-contents marker.");
  }
  if (
    tagClass === 0 &&
    (tagNumber === 16 || tagNumber === 17) &&
    !constructed
  ) {
    throw new TypeError("ASN.1 SEQUENCE and SET must be constructed.");
  }
  if (mode === "der") validateDerConstruction(tagClass, tagNumber, constructed);
  if (contentLength !== undefined && contentLength > limits.maxValueLength) {
    throw new RangeError("ASN.1 value exceeded maxValueLength.");
  }

  if (!constructed) {
    if (contentLength === undefined)
      throw new TypeError("Primitive ASN.1 values cannot be indefinite.");
    const valueEnd = state.offset + contentLength;
    if (valueEnd > end)
      throw new TypeError("ASN.1 primitive value exceeds its parent boundary.");
    const value = bytes.slice(state.offset, valueEnd);
    state.offset = valueEnd;
    if (mode === "der" && tagClass === 0)
      validatePrimitiveDer(tagNumber, value);
    return Object.freeze({
      tagClass: tagClass as 0 | 1 | 2 | 3,
      tagNumber,
      constructed: false,
      value,
    });
  }

  const children: Asn1Value[] = [];
  const valueEnd =
    contentLength === undefined ? end : state.offset + contentLength;
  if (valueEnd > end)
    throw new TypeError("ASN.1 constructed value exceeds its parent boundary.");

  if (contentLength === undefined) {
    let terminated = false;
    while (state.offset < valueEnd) {
      if (isEndOfContents(bytes, state.offset, valueEnd)) {
        state.offset += 2;
        terminated = true;
        break;
      }
      children.push(
        parseValue(bytes, state, valueEnd, depth + 1, mode, limits),
      );
    }
    if (!terminated)
      throw new TypeError(
        "Indefinite-length BER value is missing its end-of-contents marker.",
      );
  } else {
    while (state.offset < valueEnd) {
      children.push(
        parseValue(bytes, state, valueEnd, depth + 1, mode, limits),
      );
    }
    if (state.offset !== valueEnd)
      throw new TypeError(
        "ASN.1 constructed value did not end at its declared boundary.",
      );
  }

  return Object.freeze({
    tagClass: tagClass as 0 | 1 | 2 | 3,
    tagNumber,
    constructed: true,
    value: Object.freeze(children),
  });
}

/** Strict, bounded DER encoder and DER/BER decoder for CMS/PAdES structures. */
export class StrictAsn1Codec implements Asn1Codec {
  /** Encode one value using canonical DER, including canonical SET ordering. */
  encodeDer(value: Asn1Value): Uint8Array {
    return encodeValue(value, 0, { count: 0 }, DEFAULT_ASN1_LIMITS);
  }

  /** Decode exactly one canonical DER element and reject trailing or non-canonical bytes. */
  decodeDer(bytes: Uint8Array, limits: Asn1Limits): Asn1Value {
    return this.decode(bytes, limits, "der");
  }

  /** Decode one bounded BER element, including constructed indefinite-length values. */
  decodeBer(bytes: Uint8Array, limits: Asn1Limits): Asn1Value {
    return this.decode(bytes, limits, "ber");
  }

  private decode(
    bytes: Uint8Array,
    limits: Asn1Limits,
    mode: EncodingMode,
  ): Asn1Value {
    if (!(bytes instanceof Uint8Array)) {
      throw new TypeError("ASN.1 input must be a Uint8Array.");
    }
    assertLimits(limits);
    if (bytes.length > limits.maxBytes)
      throw new RangeError("ASN.1 input exceeded maxBytes.");
    const state: ParseState = { offset: 0, nodes: 0 };
    const value = parseValue(bytes, state, bytes.length, 0, mode, limits);
    if (state.offset !== bytes.length)
      throw new TypeError("ASN.1 input contains trailing bytes.");
    if (mode === "der") {
      const canonical = encodeValue(value, 0, { count: 0 }, limits);
      if (compareBytes(canonical, bytes) !== 0) {
        throw new TypeError("ASN.1 input is not canonical DER.");
      }
    }
    return value;
  }
}

/** Default stateless strict ASN.1 codec. */
export const strictAsn1Codec: Asn1Codec = Object.freeze(new StrictAsn1Codec());


// Prevent runtime replacement of the parser/encoder methods after module initialization.
Object.freeze(StrictAsn1Codec.prototype);
Object.freeze(StrictAsn1Codec);
