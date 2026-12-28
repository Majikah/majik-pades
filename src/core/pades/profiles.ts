import { MajikPAdESError } from "../errors.js";
/** Stable ETSI EN 319 142-1 baseline profile identifiers. */
export type PAdESProfileId = "B-B" | "B-T" | "B-LT" | "B-LTA";
/** Immutable document-conformance descriptor; it is not a cryptographic preset. */
export interface PAdESProfileDescriptor {
  readonly id: PAdESProfileId;
  readonly name: string;
  readonly standard: "ETSI EN 319 142-1";
  readonly standardEdition: "V1.3.1 (2026-11)";
  readonly level: PAdESProfileId;
  readonly extends: PAdESProfileId | null;
  readonly requirementSetId: string;
}
function descriptor(
  id: PAdESProfileId,
  name: string,
  predecessor: PAdESProfileId | null,
): PAdESProfileDescriptor {
  return Object.freeze({
    id,
    name,
    standard: "ETSI EN 319 142-1",
    standardEdition: "V1.3.1 (2026-11)",
    level: id,
    extends: predecessor,
    requirementSetId: "etsi-en-319-142-1-v1.3.1:" + id.toLowerCase(),
  });
}
/** Canonical immutable set of the four ETSI PAdES baseline profiles. */
export const PADES_PROFILES = Object.freeze([
  descriptor("B-B", "PAdES Baseline B-B", null),
  descriptor("B-T", "PAdES Baseline B-T", "B-B"),
  descriptor("B-LT", "PAdES Baseline B-LT", "B-T"),
  descriptor("B-LTA", "PAdES Baseline B-LTA", "B-LT"),
] as const);
/** Canonical profile type indexed by the stable profile identifier. */
export type PAdESProfile = (typeof PADES_PROFILES)[number];
/** Immutable lookup view over the canonical built-in PAdES profile descriptors. */
export class PAdESProfileRegistry {
  readonly #profiles: ReadonlyMap<string, PAdESProfileDescriptor>;
  /** Construct the registry from the canonical descriptor tuple only. */
  constructor() {
    const map = new Map<string, PAdESProfileDescriptor>();
    for (const profile of PADES_PROFILES) map.set(profile.id, profile);
    this.#profiles = map;
    Object.freeze(this);
  }
  /** Look up one of the four canonical profiles without throwing. */
  get(id: string): PAdESProfileDescriptor | undefined {
    return this.#profiles.get(id);
  }
  /** Resolve a canonical profile or throw when it is unknown. */
  require(id: string): PAdESProfileDescriptor {
    const profile = this.get(id);
    if (!profile)
      throw new MajikPAdESError(
        "ERR_PROFILE_NOT_FOUND",
        "Unknown PAdES profile: " + id,
      );
    return profile;
  }
  /** Return a new frozen snapshot in canonical baseline order. */
  list(): readonly PAdESProfileDescriptor[] {
    return Object.freeze([...this.#profiles.values()]);
  }
}
/** Shared immutable registry used by root and profiles subpath exports. */
export const PADES_PROFILE_REGISTRY = new PAdESProfileRegistry();
/** Look up a canonical PAdES baseline profile. */
export function getPAdESProfile(
  id: string,
): PAdESProfileDescriptor | undefined {
  return PADES_PROFILE_REGISTRY.get(id);
}
/** Resolve a canonical PAdES baseline profile or throw when it is unknown. */
export function requirePAdESProfile(id: string): PAdESProfileDescriptor {
  return PADES_PROFILE_REGISTRY.require(id);
}
/** List the canonical immutable PAdES baseline profiles. */
export function listPAdESProfiles(): readonly PAdESProfileDescriptor[] {
  return PADES_PROFILE_REGISTRY.list();
}
/** Type guard for the four built-in profile identifiers. */
export function isPAdESProfileId(value: string): value is PAdESProfileId {
  return PADES_PROFILE_REGISTRY.get(value) !== undefined;
}
