import { KeyId } from "@majikah/majik-key";
import { MajikPAdESError } from "../errors.js";
import type { PAdESProfileId } from "../pades/profiles.js";
import {
  algorithmIdentifierMatches,
  copyAlgorithmIdentifier,
  isValidObjectIdentifier,
  type AlgorithmIdentifier,
} from "./algorithm-identifiers.js";

/** Standards mapping for one Majik Key identifier; it is not an authorization list. */
export interface AlgorithmMapping {
  readonly keyId: string;
  readonly signatureAlgorithm: AlgorithmIdentifier;
  readonly subjectPublicKeyInfoAlgorithm: AlgorithmIdentifier;
  readonly digestAlgorithms: readonly string[];
  /**
   * Profiles for which this algorithm may be used as a standalone signer.
   * An empty list retains the OID mapping for parsing/verification but denies
   * standalone signing until an approved composition is implemented.
   */
  readonly permittedProfiles: readonly PAdESProfileId[];
}

function copyMapping(value: AlgorithmMapping): AlgorithmMapping {
  return Object.freeze({
    keyId: value.keyId,
    signatureAlgorithm: copyAlgorithmIdentifier(value.signatureAlgorithm),
    subjectPublicKeyInfoAlgorithm: copyAlgorithmIdentifier(
      value.subjectPublicKeyInfoAlgorithm,
    ),
    digestAlgorithms: Object.freeze([...value.digestAlgorithms]),
    permittedProfiles: Object.freeze([...value.permittedProfiles]),
  });
}

const BASELINE_PROFILES: readonly PAdESProfileId[] = Object.freeze([
  "B-B",
  "B-T",
  "B-LT",
  "B-LTA",
]);
const SHA256 = "2.16.840.1.101.3.4.2.1";
const SHA512 = "2.16.840.1.101.3.4.2.3";

// The KeyId namespace is supplied by Majik Key 1.5.0; literal strings keep
// this package source-compatible while coordinated upstream releases are pending.
const COMPOSITE_ML_DSA_44_ED25519_KEY_ID =
  "pq:composite-ml-dsa-44-ed25519";
const COMPOSITE_ML_DSA_65_ECDSA_P256_KEY_ID =
  "pq:composite-ml-dsa-65-ecdsa-p256";
const COMPOSITE_ML_DSA_65_ED25519_KEY_ID =
  "pq:composite-ml-dsa-65-ed25519";

/**
 * RFC 8410/RFC 8419/RFC 9881 standalone mappings and RFC 10073/RFC 10082
 * algorithm-level composite mappings. ML-DSA standalone mappings remain
 * available for parsing and verification, but are not permitted PAdES
 * signing algorithms. The Ed25519 composite is likewise registered for
 * recognition but is not enabled as a PAdES signer: ETSI TS 119 312 V2.2.1
 * Table 3.3 lists it as general purpose. The ECDSA P-256 composite is the
 * ETSI-recommended ML-DSA-65 hybrid for CAdES/XAdES/PAdES.
 *
 * RFC 10082 requires absent AlgorithmIdentifier parameters for these
 * composite identifiers. Both composite profiles use SHA-512 as the CMS
 * digest; the P-256 component itself is ecdsa-with-SHA256 as specified by
 * RFC 10073. This distinction is important: SignerInfo.digestAlgorithm is
 * SHA-512 and must not be substituted with the inner ECDSA digest.
 */
export const MAJIK_ALGORITHM_MAPPINGS: readonly AlgorithmMapping[] =
  Object.freeze([
    copyMapping({
      keyId: KeyId.ED25519,
      signatureAlgorithm: { oid: "1.3.101.112" },
      subjectPublicKeyInfoAlgorithm: { oid: "1.3.101.112" },
      digestAlgorithms: [SHA512],
      permittedProfiles: BASELINE_PROFILES,
    }),
    copyMapping({
      keyId: KeyId.ML_DSA_44,
      signatureAlgorithm: { oid: "2.16.840.1.101.3.4.3.17" },
      subjectPublicKeyInfoAlgorithm: { oid: "2.16.840.1.101.3.4.3.17" },
      digestAlgorithms: [SHA256],
      permittedProfiles: [],
    }),
    copyMapping({
      keyId: KeyId.ML_DSA_65,
      signatureAlgorithm: { oid: "2.16.840.1.101.3.4.3.18" },
      subjectPublicKeyInfoAlgorithm: { oid: "2.16.840.1.101.3.4.3.18" },
      digestAlgorithms: [SHA512],
      permittedProfiles: [],
    }),
    copyMapping({
      keyId: KeyId.ML_DSA_87,
      signatureAlgorithm: { oid: "2.16.840.1.101.3.4.3.19" },
      subjectPublicKeyInfoAlgorithm: { oid: "2.16.840.1.101.3.4.3.19" },
      digestAlgorithms: [SHA256],
      permittedProfiles: [],
    }),
    copyMapping({
      keyId: COMPOSITE_ML_DSA_44_ED25519_KEY_ID,
      signatureAlgorithm: { oid: "1.3.6.1.5.5.7.6.39" },
      subjectPublicKeyInfoAlgorithm: { oid: "1.3.6.1.5.5.7.6.39" },
      digestAlgorithms: [SHA512],
      permittedProfiles: [],
    }),
    copyMapping({
      keyId: COMPOSITE_ML_DSA_65_ECDSA_P256_KEY_ID,
      signatureAlgorithm: { oid: "1.3.6.1.5.5.7.6.45" },
      subjectPublicKeyInfoAlgorithm: { oid: "1.3.6.1.5.5.7.6.45" },
      digestAlgorithms: [SHA512],
      permittedProfiles: BASELINE_PROFILES,
    }),
    copyMapping({
      keyId: COMPOSITE_ML_DSA_65_ED25519_KEY_ID,
      signatureAlgorithm: { oid: "1.3.6.1.5.5.7.6.48" },
      subjectPublicKeyInfoAlgorithm: { oid: "1.3.6.1.5.5.7.6.48" },
      digestAlgorithms: [SHA512],
      permittedProfiles: [],
    }),
  ]);

/** Immutable lookup over CMS/X.509 mappings without duplicating Majik Key metadata. */
export class AlgorithmIdentifierRegistry {
  readonly #byKey: ReadonlyMap<string, AlgorithmMapping>;
  readonly #byOid: ReadonlyMap<string, AlgorithmMapping>;

  /** @param mappings Standards mapping records; duplicate keys and conflicting OIDs are rejected. */
  constructor(
    mappings: readonly AlgorithmMapping[] = MAJIK_ALGORITHM_MAPPINGS,
  ) {
    const byKey = new Map<string, AlgorithmMapping>();
    const byOid = new Map<string, AlgorithmMapping>();
    for (const raw of mappings) {
      if (!raw.keyId || byKey.has(raw.keyId)) {
        throw new MajikPAdESError(
          "ERR_INVALID_ARGUMENT",
          "Missing or duplicate algorithm mapping for " + raw.keyId,
        );
      }
      const mapping = copyMapping(raw);
      if (
        !mapping.digestAlgorithms.length ||
        mapping.digestAlgorithms.some((oid) => !isValidObjectIdentifier(oid)) ||
        mapping.permittedProfiles.some(
          (profile) => !BASELINE_PROFILES.includes(profile),
        )
      ) {
        throw new MajikPAdESError(
          "ERR_INVALID_ARGUMENT",
          "Algorithm mappings require valid digest OIDs and known PAdES profile identifiers.",
        );
      }
      byKey.set(mapping.keyId, mapping);
      for (const oid of [
        mapping.signatureAlgorithm.oid,
        mapping.subjectPublicKeyInfoAlgorithm.oid,
      ]) {
        const existing = byOid.get(oid);
        if (existing && existing.keyId !== mapping.keyId) {
          throw new MajikPAdESError(
            "ERR_INVALID_ARGUMENT",
            "Ambiguous algorithm OID mapping: " + oid,
          );
        }
        byOid.set(oid, mapping);
      }
    }
    this.#byKey = byKey;
    this.#byOid = byOid;
    Object.freeze(this);
  }

  /** Resolve a mapping by Majik Key identifier, even when standalone use is not authorized. */
  resolveForKey(keyId: string): AlgorithmMapping | undefined {
    const value = this.#byKey.get(keyId);
    return value ? copyMapping(value) : undefined;
  }

  /** Resolve a recognized signature or SubjectPublicKeyInfo OID. */
  resolveByOid(oid: string): AlgorithmMapping | undefined {
    if (!isValidObjectIdentifier(oid)) return undefined;
    const value = this.#byOid.get(oid);
    return value ? copyMapping(value) : undefined;
  }

  /**
   * Resolve an identifier only when OID and parameters exactly match the
   * registered form. For Ed25519/ML-DSA, parameters must be absent.
   */
  resolveIdentifier(
    identifier: AlgorithmIdentifier,
    kind: "signature" | "subjectPublicKeyInfo" = "signature",
  ): AlgorithmMapping | undefined {
    if (!identifier || !isValidObjectIdentifier(identifier.oid))
      return undefined;
    const mapping = this.#byOid.get(identifier.oid);
    if (!mapping) return undefined;
    const expected =
      kind === "signature"
        ? mapping.signatureAlgorithm
        : mapping.subjectPublicKeyInfoAlgorithm;
    return algorithmIdentifierMatches(identifier, expected)
      ? copyMapping(mapping)
      : undefined;
  }

  /** Return a frozen snapshot of standards mappings. */
  list(): readonly AlgorithmMapping[] {
    return Object.freeze([...this.#byKey.values()].map(copyMapping));
  }
}

/** Default immutable CMS/X.509 mapping registry. */
export const ALGORITHM_IDENTIFIER_REGISTRY = new AlgorithmIdentifierRegistry();


Object.freeze(AlgorithmIdentifierRegistry.prototype);
Object.freeze(AlgorithmIdentifierRegistry);
