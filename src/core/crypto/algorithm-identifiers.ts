import { SECURITY_LIMITS } from "../security/limits.js";

/** ASN.1 AlgorithmIdentifier represented at the CMS/X.509 boundary. */
export interface AlgorithmIdentifier {
  /** Dotted-decimal object identifier. */ readonly oid: string;
  /** DER-encoded parameters when the governing specification defines them. */ readonly parameters?: Uint8Array;
}
/** Validate the dotted-decimal OID text form and its first/second arc constraints. */
export function isValidObjectIdentifier(oid: string): boolean {
  if (typeof oid !== "string" || oid.length === 0 || oid.length > 256)
    return false;
  const arcs = oid.split(".");
  if (arcs.length < 2 || arcs.some((arc) => !/^(0|[1-9][0-9]*)$/.test(arc)))
    return false;
  const first = Number(arcs[0]);
  const second = Number(arcs[1]);
  return (
    Number.isSafeInteger(first) &&
    first >= 0 &&
    first <= 2 &&
    Number.isSafeInteger(second) &&
    second >= 0 &&
    (first === 2 || second < 40)
  );
}
/** Compare AlgorithmIdentifiers exactly; absent parameters never equal an encoded value. */
export function algorithmIdentifierMatches(
  actual: AlgorithmIdentifier,
  expected: AlgorithmIdentifier,
): boolean {
  if (!actual || !expected || actual.oid !== expected.oid) return false;
  const a = actual.parameters;
  const b = expected.parameters;
  if (a === undefined || b === undefined)
    return a === undefined && b === undefined;
  if (
    !(a instanceof Uint8Array) ||
    !(b instanceof Uint8Array) ||
    a.length > SECURITY_LIMITS.maxAsn1Bytes ||
    b.length > SECURITY_LIMITS.maxAsn1Bytes ||
    a.length !== b.length
  )
    return false;
  let difference = 0;
  for (let i = 0; i < a.length; i++) difference |= a[i]! ^ b[i]!;
  return difference === 0;
}
/** Clone and freeze an identifier without sharing mutable parameter bytes. */
export function copyAlgorithmIdentifier(
  value: AlgorithmIdentifier,
): AlgorithmIdentifier {
  if (!value || !isValidObjectIdentifier(value.oid))
    throw new TypeError(
      "AlgorithmIdentifier requires a valid dotted-decimal OID.",
    );
  if (
    value.parameters !== undefined &&
    !(value.parameters instanceof Uint8Array)
  ) {
    throw new TypeError("AlgorithmIdentifier parameters must be a Uint8Array.");
  }
  if (
    value.parameters !== undefined &&
    value.parameters.length > SECURITY_LIMITS.maxAsn1Bytes
  ) {
    throw new RangeError("AlgorithmIdentifier parameters exceed the package ASN.1 byte ceiling.");
  }
  return Object.freeze({
    oid: value.oid,
    ...(value.parameters !== undefined
      ? { parameters: Uint8Array.from(value.parameters) }
      : {}),
  });
}
