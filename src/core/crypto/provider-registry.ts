import { MajikPAdESError } from "../errors.js";
import { copyAlgorithmIdentifier } from "./algorithm-identifiers.js";
import type { SignatureProvider } from "./signer-provider.js";
/** Immutable registry of provider snapshots. */
export class SignatureProviderRegistry {
  readonly #providers: ReadonlyMap<string, SignatureProvider>;
  /** @param providers Providers to register; empty and duplicate identifiers are rejected. */
  constructor(providers: readonly SignatureProvider[]) {
    const map = new Map<string, SignatureProvider>();
    for (const provider of providers) {
      if (
        !provider ||
        typeof provider.id !== "string" ||
        provider.id.trim().length === 0 ||
        !provider.algorithm ||
        typeof provider.algorithm.oid !== "string" ||
        typeof provider.sign !== "function" ||
        typeof provider.verify !== "function"
      ) {
        throw new MajikPAdESError(
          "ERR_INVALID_ARGUMENT",
          "Signature provider must expose a non-empty id, AlgorithmIdentifier, sign, and verify.",
        );
      }
      if (map.has(provider.id))
        throw new MajikPAdESError(
          "ERR_DUPLICATE_PROVIDER",
          "Duplicate signature provider: " + provider.id,
        );
      const algorithm = copyAlgorithmIdentifier(provider.algorithm);
      const sign: SignatureProvider["sign"] = provider.sign.bind(provider);
      const verify: SignatureProvider["verify"] =
        provider.verify.bind(provider);
      const snapshot: SignatureProvider = Object.freeze({
        id: provider.id,
        get algorithm() {
          return copyAlgorithmIdentifier(algorithm);
        },
        sign,
        verify,
      });
      map.set(provider.id, snapshot);
    }
    this.#providers = map;
    Object.freeze(this);
  }
  /** Look up a provider snapshot without throwing. */
  get(id: string): SignatureProvider | undefined {
    return this.#providers.get(id);
  }
  /** Resolve a provider or throw a typed error. */
  require(id: string): SignatureProvider {
    const p = this.get(id);
    if (!p)
      throw new MajikPAdESError(
        "ERR_PROVIDER_NOT_FOUND",
        "No signature provider is registered as " + id + ".",
      );
    return p;
  }
  /** Return a frozen provider list ordered by stable identifier. */
  list(): readonly SignatureProvider[] {
    return Object.freeze(
      [...this.#providers.values()].sort((a, b) => a.id.localeCompare(b.id)),
    );
  }
}


Object.freeze(SignatureProviderRegistry.prototype);
Object.freeze(SignatureProviderRegistry);
