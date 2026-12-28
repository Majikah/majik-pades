import type { MajikKey } from "@majikah/majik-key";
import { MajikKeySignatureAdapter } from "@majikah/majik-signature";
import type { KeyProvider } from "../../core/crypto/key-provider.js";
import { ALGORITHM_IDENTIFIER_REGISTRY } from "../../core/crypto/algorithm-registry.js";
import { MajikSignatureAdapter } from "./signer-provider.js";

/** Ready-to-use Majik adapters for low-level PAdES workflows. */
export interface MajikPAdESAdapters {
  /** Account-scoped Majik Key custody adapter from Majik Signature. */
  readonly keyProvider: MajikKeySignatureAdapter;
  /** Majik Signature handlers paired with this package's CMS/X.509 mappings. */
  readonly signatureAdapter: MajikSignatureAdapter;
}

/**
 * Build the two public adapters used by MajikPAdES without making consumers
 * manually compose Majik Key custody and CMS/X.509 signature mapping.
 */
export function createMajikPAdESAdapters(account: MajikKey): MajikPAdESAdapters {
  const keyProvider = new MajikKeySignatureAdapter(account);
  const signatureAdapter = new MajikSignatureAdapter(
    keyProvider,
    ALGORITHM_IDENTIFIER_REGISTRY,
  );
  return Object.freeze({ keyProvider, signatureAdapter });
}

/** Bind PAdES CMS/X.509 mappings to an existing compatible key provider. */
export function createMajikPAdESSignatureAdapter(
  keyProvider: KeyProvider,
): MajikSignatureAdapter {
  return new MajikSignatureAdapter(keyProvider, ALGORITHM_IDENTIFIER_REGISTRY);
}
