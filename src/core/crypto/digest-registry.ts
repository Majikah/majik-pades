/** Standards-defined digest identifier used in CMS structures. */
export interface DigestAlgorithmDescriptor {
  readonly name: string;
  readonly oid: string;
  readonly outputLength: number;
}
const DIGESTS: readonly DigestAlgorithmDescriptor[] = Object.freeze([
  Object.freeze({
    name: "SHA-256",
    oid: "2.16.840.1.101.3.4.2.1",
    outputLength: 32,
  }),
  Object.freeze({
    name: "SHA-384",
    oid: "2.16.840.1.101.3.4.2.2",
    outputLength: 48,
  }),
  Object.freeze({
    name: "SHA-512",
    oid: "2.16.840.1.101.3.4.2.3",
    outputLength: 64,
  }),
]);
/** Immutable digest metadata registry; this is not a key/algorithm support allowlist. */
export class DigestAlgorithmRegistry {
  readonly #byOid: ReadonlyMap<string, DigestAlgorithmDescriptor>;
  /** @param entries Optional standards digest descriptors; duplicate OIDs are rejected. */
  constructor(entries: readonly DigestAlgorithmDescriptor[] = DIGESTS) {
    const map = new Map<string, DigestAlgorithmDescriptor>();
    for (const entry of entries) {
      if (map.has(entry.oid))
        throw new TypeError("Duplicate digest OID: " + entry.oid);
      map.set(entry.oid, Object.freeze({ ...entry }));
    }
    this.#byOid = map;
    Object.freeze(this);
  }
  /** Resolve digest metadata by dotted OID. */
  get(oid: string): DigestAlgorithmDescriptor | undefined {
    return this.#byOid.get(oid);
  }
  /** Resolve a digest OID or throw when it is not registered. */
  require(oid: string): DigestAlgorithmDescriptor {
    const value = this.get(oid);
    if (!value) throw new TypeError("Unsupported digest OID: " + oid);
    return value;
  }
  /** Return a frozen digest descriptor snapshot. */
  list(): readonly DigestAlgorithmDescriptor[] {
    return Object.freeze([...this.#byOid.values()]);
  }
}
/** Default immutable standards digest registry. */
export const DIGEST_ALGORITHM_REGISTRY = new DigestAlgorithmRegistry();
