import type { Asn1Limits } from "./types.js";
import { SECURITY_LIMITS } from "../security/limits.js";

/** Shared conservative limits for ASN.1 values processed by the PAdES core. */
export const DEFAULT_ASN1_LIMITS: Asn1Limits = Object.freeze({
  maxBytes: SECURITY_LIMITS.maxAsn1Bytes,
  maxDepth: SECURITY_LIMITS.maxAsn1Depth,
  maxNodes: SECURITY_LIMITS.maxAsn1Nodes,
  maxValueLength: SECURITY_LIMITS.maxAsn1Bytes,
});
