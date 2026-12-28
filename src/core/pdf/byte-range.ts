import type { PreparedPdfSignature } from "./types.js";
import { SECURITY_LIMITS } from "../security/limits.js";

/** A PDF signature ByteRange represented as two covered byte intervals. */
export type PdfByteRange = readonly [number, number, number, number];

/** The exact Contents token span excluded from a signature's ByteRange. */
export interface PdfContentsGap {
  readonly start: number;
  readonly end: number;
}

/** Compute the canonical two-segment ByteRange around a PDF Contents token. */
export function createPdfByteRange(
  revisionLength: number,
  contentsGap: PdfContentsGap,
): PdfByteRange {
  assertSafeOffset(revisionLength, "revisionLength");
  if (revisionLength > SECURITY_LIMITS.maxPdfDocumentBytes) {
    throw new RangeError("PDF revision exceeds the hard document byte ceiling.");
  }
  assertSafeOffset(contentsGap.start, "contentsGap.start");
  assertSafeOffset(contentsGap.end, "contentsGap.end");
  if (contentsGap.start <= 0 || contentsGap.end <= contentsGap.start ||
      contentsGap.end >= revisionLength) {
    throw new RangeError("PDF Contents gap must be a non-empty interior span of the signed revision.");
  }
  return Object.freeze([
    0,
    contentsGap.start,
    contentsGap.end,
    revisionLength - contentsGap.end,
  ] as const);
}

/**
 * Validate strict two-segment coverage. When an expected gap is supplied, it
 * must be the only excluded region; the range must end at the signed revision.
 */
export function validatePdfByteRange(
  byteRange: PdfByteRange,
  revisionLength: number,
  expectedGap?: PdfContentsGap,
): void {
  assertSafeOffset(revisionLength, "revisionLength");
  if (revisionLength > SECURITY_LIMITS.maxPdfDocumentBytes) {
    throw new RangeError("PDF revision exceeds the hard document byte ceiling.");
  }
  if (!(byteRange instanceof Array) || byteRange.length !== 4 || byteRange.some((value) => !Number.isSafeInteger(value) || value < 0)) {
    throw new TypeError("PDF ByteRange must contain four non-negative safe integers.");
  }
  const [firstOffset, firstLength, secondOffset, secondLength] = byteRange;
  if (firstOffset !== 0) throw new TypeError("PDF ByteRange must begin at byte zero.");
  if (firstLength === 0 || secondLength <= 0 || secondOffset <= firstLength) {
    throw new TypeError("PDF ByteRange contains an empty, overlapping, or gap-free segment.");
  }
  const coveredEnd = secondOffset + secondLength;
  if (!Number.isSafeInteger(coveredEnd) || coveredEnd !== revisionLength) {
    throw new TypeError("PDF ByteRange must end exactly at the signed revision boundary.");
  }
  if (expectedGap) {
    assertSafeOffset(expectedGap.start, "expectedGap.start");
    assertSafeOffset(expectedGap.end, "expectedGap.end");
    if (expectedGap.start <= 0 || expectedGap.end <= expectedGap.start ||
        expectedGap.end >= revisionLength) {
      throw new RangeError("Expected PDF Contents gap must be a non-empty interior span of the signed revision.");
    }
    if (firstLength !== expectedGap.start || secondOffset !== expectedGap.end) {
      throw new TypeError("PDF ByteRange does not exclude exactly the signature Contents token.");
    }
  }
}

/** Return a fresh buffer containing only bytes covered by a validated ByteRange. */
export function extractPdfSignedBytes(
  document: Uint8Array,
  byteRange: PdfByteRange,
  revisionLength: number,
  expectedGap?: PdfContentsGap,
): Uint8Array {
  if (!(document instanceof Uint8Array) || document.length > SECURITY_LIMITS.maxPdfDocumentBytes) {
    throw new RangeError("PDF document must be a Uint8Array within the hard document byte ceiling.");
  }
  validatePdfByteRange(byteRange, revisionLength, expectedGap);
  if (revisionLength > document.length) {
    throw new RangeError("Signed PDF revision extends beyond the supplied document.");
  }
  const [, firstLength, secondOffset, secondLength] = byteRange;
  const output = new Uint8Array(firstLength + secondLength);
  output.set(document.subarray(0, firstLength), 0);
  output.set(document.subarray(secondOffset, secondOffset + secondLength), firstLength);
  return output;
}

/** Replace a fixed-size PDF hexadecimal Contents placeholder without moving offsets. */
export function embedPdfContents(
  document: Uint8Array,
  gap: PdfContentsGap,
  encodedSignature: Uint8Array,
): Uint8Array {
  if (!(document instanceof Uint8Array) || document.length > SECURITY_LIMITS.maxPdfDocumentBytes) {
    throw new RangeError("PDF document must be a Uint8Array within the hard document byte ceiling.");
  }
  if (!(encodedSignature instanceof Uint8Array) ||
      encodedSignature.length === 0 ||
      encodedSignature.length > SECURITY_LIMITS.maxPdfContentsBytes) {
    throw new RangeError("Encoded signature must be non-empty Uint8Array data within the Contents limit.");
  }
  assertSafeOffset(gap.start, "gap.start");
  assertSafeOffset(gap.end, "gap.end");
  if (gap.start < 1 || gap.end > document.length || gap.end <= gap.start) {
    throw new RangeError("PDF Contents gap is outside the document.");
  }
  if (document[gap.start]! !== 0x3c || document[gap.end - 1]! !== 0x3e) {
    throw new TypeError("PDF Contents gap must cover the complete hexadecimal string token, including angle brackets.");
  }
  const contentStart = gap.start + 1;
  const hexCapacity = gap.end - contentStart - 1;
  if (encodedSignature.length === 0 || hexCapacity <= 0 ||
      hexCapacity % 2 !== 0 || encodedSignature.length * 2 > hexCapacity) {
    throw new RangeError("CMS signature does not fit the reserved PDF Contents capacity.");
  }
  const output = new Uint8Array(document);
  const hex = new TextEncoder().encode(bytesToUpperHex(encodedSignature).padEnd(hexCapacity, "0"));
  output.set(hex, contentStart);
  return output;
}

/** Return a defensive immutable snapshot of a prepared signature. */
export function snapshotPreparedPdfSignature(
  prepared: PreparedPdfSignature,
): PreparedPdfSignature {
  if (
    typeof prepared !== "object" ||
    prepared === null ||
    !(prepared.document instanceof Uint8Array) ||
    prepared.document.length === 0 ||
    prepared.document.length > SECURITY_LIMITS.maxPdfDocumentBytes
  ) {
    throw new TypeError("Prepared PDF signature must contain a bounded, non-empty document.");
  }
  if (
    !Number.isSafeInteger(prepared.contentsOffset) ||
    prepared.contentsOffset < 1 ||
    !Number.isSafeInteger(prepared.contentsCapacity) ||
    prepared.contentsCapacity < 1 ||
    prepared.contentsCapacity > SECURITY_LIMITS.maxPdfContentsBytes ||
    !Number.isSafeInteger(prepared.contentsCapacity * 2) ||
    typeof prepared.fieldName !== "string" ||
    prepared.fieldName.trim().length === 0 ||
    prepared.fieldName.length > SECURITY_LIMITS.maxPdfFieldNameLength ||
    !Number.isSafeInteger(prepared.revision) ||
    prepared.revision < 1 ||
    !Array.isArray(prepared.byteRange) ||
    prepared.byteRange.length !== 4
  ) {
    throw new TypeError("Prepared PDF signature metadata is invalid or exceeds configured limits.");
  }
  const document = new Uint8Array(prepared.document);
  const byteRange = Object.freeze([
    prepared.byteRange[0],
    prepared.byteRange[1],
    prepared.byteRange[2],
    prepared.byteRange[3],
  ]) as PdfByteRange;
  const gap: PdfContentsGap = {
    start: prepared.contentsOffset,
    end: prepared.contentsOffset + prepared.contentsCapacity * 2 + 2,
  };
  validatePdfByteRange(byteRange, document.length, gap);
  return Object.freeze({
    document,
    byteRange,
    contentsOffset: prepared.contentsOffset,
    contentsCapacity: prepared.contentsCapacity,
    fieldName: prepared.fieldName,
    revision: prepared.revision,
  });
}

function bytesToUpperHex(bytes: Uint8Array): string {
  let output = "";
  for (const byte of bytes) output += byte.toString(16).padStart(2, "0").toUpperCase();
  return output;
}

function assertSafeOffset(value: number, name: string): void {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new RangeError(`${name} must be a non-negative safe integer.`);
  }
}
