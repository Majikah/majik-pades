import { KEY_ALGORITHMS, KeyId } from "@majikah/majik-key";
import type { MajikKey } from "@majikah/majik-key";
import { SIGNATURE_HANDLER_REGISTRY, MajikKeySignatureAdapter } from "@majikah/majik-signature";
import { ALGORITHM_IDENTIFIER_REGISTRY } from "../../core/crypto/algorithm-registry.js";
import { SIGNATURE_PROFILE_PADES_ED25519_MLDSA65 } from "../../core/pades/hybrid-profile.js";

/**
 * PAdES-specific extension of Majik Signature's Majik Key account adapter.
 * Majik Signature owns account-scoped references, public-key copying, lock
 * checks, and operation-scoped private-key copying/zeroization. This class
 * retains only the PAdES Hybrid Standard preflight and paired references.
 */
export class MajikKeyAdapter extends MajikKeySignatureAdapter {
  readonly #account: MajikKey;

  /** @param account Majik Key account owning the signing keys. */
  constructor(account: MajikKey) {
    super(account);
    this.#account = account;
    Object.freeze(this);
  }

  /**
   * Require both standalone key slots plus matching handler and CMS/X.509
   * mappings before the two-revision Hybrid Standard workflow can begin.
   */
  assertHybridProfileAvailable(allowExperimentalAlgorithms = false): void {
    if (this.#account.isLocked) {
      throw new Error("MajikKey is locked. Unlock it before PAdES signing.");
    }
    const missing = SIGNATURE_PROFILE_PADES_ED25519_MLDSA65.filter(
      (keyId) => !this.#account.hasKey(keyId),
    );
    if (missing.length > 0) {
      throw new TypeError(
        "Majik Key account is missing required PAdES hybrid signing keys: " +
        missing.join(", ") +
        ". Required keys: " +
        SIGNATURE_PROFILE_PADES_ED25519_MLDSA65.join(", "),
      );
    }
    for (const keyId of SIGNATURE_PROFILE_PADES_ED25519_MLDSA65) {
      const definition = KEY_ALGORITHMS[keyId];
      if (
        !definition || definition.id !== keyId ||
        definition.purpose !== "signature" || !definition.implemented ||
        (definition.status !== "stable" &&
          !(definition.status === "experimental" && allowExperimentalAlgorithms))
      ) {
        throw new TypeError(
          "Required PAdES hybrid signing algorithm is unavailable or not opted in for this operation: " + keyId,
        );
      }
      const handler = SIGNATURE_HANDLER_REGISTRY.get(keyId);
      const mapping = ALGORITHM_IDENTIFIER_REGISTRY.resolveForKey(keyId);
      if (
        !handler ||
        handler.keyId !== keyId ||
        handler.standard !== definition.standard ||
        handler.status !== definition.status ||
        !mapping ||
        mapping.keyId !== keyId ||
        mapping.digestAlgorithms.length === 0
      ) {
        throw new TypeError(
          "Required PAdES hybrid key has no matching Majik Signature handler and CMS/X.509 mapping: " + keyId,
        );
      }
    }
  }

  /** Return both account-bound standalone references after validating the profile. */
  hybridReferences(allowExperimentalAlgorithms = false): Readonly<{
    ed25519: ReturnType<MajikKeySignatureAdapter["reference"]>;
    mlDsa65: ReturnType<MajikKeySignatureAdapter["reference"]>;
  }> {
    this.assertHybridProfileAvailable(allowExperimentalAlgorithms);
    return Object.freeze({
      ed25519: this.reference(SIGNATURE_PROFILE_PADES_ED25519_MLDSA65[0]),
      mlDsa65: this.reference(SIGNATURE_PROFILE_PADES_ED25519_MLDSA65[1]),
    });
  }
}

Object.freeze(MajikKeyAdapter.prototype);
Object.freeze(MajikKeyAdapter);
