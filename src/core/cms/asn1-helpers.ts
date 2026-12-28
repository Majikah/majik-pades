import type { Asn1Value } from "../asn1/types.js";
import type { Asn1Codec } from "../asn1/codec.js";

export const UNIVERSAL = Object.freeze({
  boolean: 1,
  integer: 2,
  bitString: 3,
  octetString: 4,
  null: 5,
  objectIdentifier: 6,
  sequence: 16,
  set: 17,
} as const);

export function primitive(tagNumber: number, value: Uint8Array): Asn1Value {
  return Object.freeze({
    tagClass: 0,
    tagNumber,
    constructed: false,
    value: new Uint8Array(value),
  });
}

export function constructed(
  tagNumber: number,
  value: readonly Asn1Value[],
): Asn1Value {
  return Object.freeze({
    tagClass: 0,
    tagNumber,
    constructed: true,
    value: Object.freeze([...value]),
  });
}

export function contextPrimitive(
  tagNumber: number,
  value: Uint8Array,
): Asn1Value {
  return Object.freeze({
    tagClass: 2,
    tagNumber,
    constructed: false,
    value: new Uint8Array(value),
  });
}

export function contextConstructed(
  tagNumber: number,
  value: readonly Asn1Value[],
): Asn1Value {
  return Object.freeze({
    tagClass: 2,
    tagNumber,
    constructed: true,
    value: Object.freeze([...value]),
  });
}

export function encodeObjectIdentifier(oid: string): Uint8Array {
  const components = oid.split(".");
  if (
    components.length < 2 ||
    components.some((part) => !/^(0|[1-9][0-9]*)$/.test(part))
  ) {
    throw new TypeError(`Invalid object identifier: ${oid}`);
  }
  const arcs = components.map((part) => BigInt(part));
  const first = arcs[0]!;
  const second = arcs[1]!;
  if (first > 2n || (first < 2n && second > 39n)) {
    throw new TypeError(`Invalid first arcs in object identifier: ${oid}`);
  }
  const encoded: number[] = [];
  appendBase128(encoded, first * 40n + second);
  for (const arc of arcs.slice(2)) appendBase128(encoded, arc);
  return Uint8Array.from(encoded);
}

function appendBase128(output: number[], value: bigint): void {
  if (value < 0n)
    throw new TypeError("Object identifier arcs cannot be negative.");
  const groups: number[] = [];
  do {
    groups.unshift(Number(value & 0x7fn));
    value >>= 7n;
  } while (value > 0n);
  for (let index = 0; index < groups.length - 1; index += 1)
    groups[index] = groups[index]! | 0x80;
  output.push(...groups);
}

export function decodeObjectIdentifier(bytes: Uint8Array): string {
  if (bytes.length === 0)
    throw new TypeError("Object identifier value cannot be empty.");
  const subidentifiers: bigint[] = [];
  let value = 0n;
  let inArc = false;
  for (const octet of bytes) {
    if (!inArc && octet === 0x80)
      throw new TypeError("Object identifier arc is not minimally encoded.");
    value = (value << 7n) | BigInt(octet & 0x7f);
    inArc = true;
    if ((octet & 0x80) === 0) {
      subidentifiers.push(value);
      value = 0n;
      inArc = false;
    }
  }
  if (inArc || subidentifiers.length === 0)
    throw new TypeError("Object identifier value is truncated.");
  const firstCombined = subidentifiers.shift();
  if (firstCombined === undefined)
    throw new TypeError(
      "Object identifier is missing its first subidentifier.",
    );
  let firstArc = 2n;
  let secondArc = firstCombined - 80n;
  if (firstCombined < 40n) {
    firstArc = 0n;
    secondArc = firstCombined;
  } else if (firstCombined < 80n) {
    firstArc = 1n;
    secondArc = firstCombined - 40n;
  }
  return [firstArc, secondArc, ...subidentifiers].map(String).join(".");
}

export function encodeInteger(value: number): Uint8Array {
  if (!Number.isSafeInteger(value))
    throw new RangeError("CMS version must be a safe integer.");
  if (value === 0) return Uint8Array.of(0);
  const negative = value < 0;
  let magnitude = BigInt(Math.abs(value));
  const octets: number[] = [];
  while (magnitude > 0n) {
    octets.unshift(Number(magnitude & 0xffn));
    magnitude >>= 8n;
  }
  if (negative) {
    for (let index = 0; index < octets.length; index += 1)
      octets[index] = octets[index]! ^ 0xff;
    for (let index = octets.length - 1; index >= 0; index -= 1) {
      octets[index] = octets[index]! + 1;
      if (octets[index]! <= 0xff) break;
      octets[index] = 0;
    }
    if ((octets[0]! & 0x80) === 0) octets.unshift(0xff);
  } else if ((octets[0]! & 0x80) !== 0) {
    octets.unshift(0);
  }
  return Uint8Array.from(octets);
}

export function decodeInteger(value: Asn1Value): number {
  if (
    value.tagClass !== 0 ||
    value.tagNumber !== UNIVERSAL.integer ||
    value.constructed ||
    !(value.value instanceof Uint8Array) ||
    value.value.length === 0
  ) {
    throw new TypeError("Expected a non-empty ASN.1 INTEGER.");
  }
  let decoded = 0n;
  for (const octet of value.value) decoded = (decoded << 8n) | BigInt(octet);
  if ((value.value[0]! & 0x80) !== 0) {
    decoded -= 1n << BigInt(value.value.length * 8);
  }
  const numeric = Number(decoded);
  if (!Number.isSafeInteger(numeric))
    throw new RangeError("ASN.1 INTEGER exceeds the safe integer range.");
  return numeric;
}

export function expectConstructed(
  value: Asn1Value,
  tagClass: number,
  tagNumber: number,
  description: string,
): readonly Asn1Value[] {
  if (
    value.tagClass !== tagClass ||
    value.tagNumber !== tagNumber ||
    !value.constructed ||
    !Array.isArray(value.value)
  ) {
    throw new TypeError(`Expected ${description}.`);
  }
  return value.value;
}

export function expectPrimitive(
  value: Asn1Value,
  tagClass: number,
  tagNumber: number,
  description: string,
): Uint8Array {
  if (
    value.tagClass !== tagClass ||
    value.tagNumber !== tagNumber ||
    value.constructed ||
    !(value.value instanceof Uint8Array)
  ) {
    throw new TypeError(`Expected ${description}.`);
  }
  return value.value;
}

export function expectOid(value: Asn1Value, description: string): string {
  return decodeObjectIdentifier(
    expectPrimitive(value, 0, UNIVERSAL.objectIdentifier, description),
  );
}

export function compareDerValues(
  left: Asn1Value,
  right: Asn1Value,
  codec: Asn1Codec,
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
