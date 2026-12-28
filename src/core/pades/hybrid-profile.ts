import { KeyId, type KeyId as MajikKeyId } from "@majikah/majik-key";

/**
 * MajikPAdES Hybrid Standard signing profile.
 *
 * This is an orchestration profile over two standalone algorithms, not an
 * RFC 10073 composite algorithm. It creates two serial PAdES signatures in
 * separate incremental PDF revisions: Ed25519 first, then ML-DSA-65.
 */
export const SIGNATURE_PROFILE_PADES_ED25519_MLDSA65 = Object.freeze([
  KeyId.ED25519,
  KeyId.ML_DSA_65,
] as const satisfies readonly MajikKeyId[]);

/** Stable identifier for the two-signature MajikPAdES hybrid workflow. */
export const PADES_HYBRID_SIGNATURE_PROFILE_ID =
  "PADES_ED25519_MLDSA65" as const;

/** Standalone CMS signature AlgorithmIdentifier OIDs used by the two components. */
export const PADES_HYBRID_SIGNATURE_ALGORITHM_OIDS = Object.freeze({
  ed25519: "1.3.101.112",
  mlDsa65: "2.16.840.1.101.3.4.3.18",
} as const);
