import type { Asn1Limits } from "./types.js";

/** Shared conservative limits for ASN.1 values processed by the PAdES core. */
export const DEFAULT_ASN1_LIMITS: Asn1Limits = Object.freeze({
  maxBytes: 16 * 1024 * 1024,
  maxDepth: 64,
  maxNodes: 100_000,
  maxValueLength: 16 * 1024 * 1024,
});
