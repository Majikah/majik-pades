import { KEY_ALGORITHMS, KeyId } from "@majikah/majik-key";
import type { MajikKey } from "@majikah/majik-key";
import { SIGNATURE_HANDLER_REGISTRY } from "@majikah/majik-signature";
import { ALGORITHM_IDENTIFIER_REGISTRY } from "../../core/crypto/algorithm-registry.js";
import type {
  KeyProvider,
  SigningKeyReference,
} from "../../core/crypto/key-provider.js";
import { SIGNATURE_PROFILE_PADES_ED25519_MLDSA65 } from "../../core/pades/hybrid-profile.js";
/**
 * Adapt one lockable MajikKey account to the PAdES key boundary.
 * Majik Key's public getPrivateKey() returns a live account-owned buffer;
 * this adapter copies it for the callback and wipes only that temporary copy.
 */
export class MajikKeyAdapter implements KeyProvider {
  readonly #account: MajikKey;
  /** @param account Majik Key account owning the signing keys. */
  constructor(account: MajikKey) {
    this.#account = account;
    Object.freeze(this);
  }
  /**
   * Require both standalone key slots and active registry implementations
   * before the PAdES Hybrid Standard workflow can begin.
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

  /** Return both account-bound references after validating the entire profile. */
  hybridReferences(allowExperimentalAlgorithms = false): Readonly<{
    ed25519: SigningKeyReference;
    mlDsa65: SigningKeyReference;
  }> {
    this.assertHybridProfileAvailable(allowExperimentalAlgorithms);
    return Object.freeze({
      ed25519: this.reference(SIGNATURE_PROFILE_PADES_ED25519_MLDSA65[0]),
      mlDsa65: this.reference(SIGNATURE_PROFILE_PADES_ED25519_MLDSA65[1]),
    });
  }

  /** Create an opaque reference bound to this account and a public signature KeyId. */
  reference(keyId: string): SigningKeyReference {
    const definition = KEY_ALGORITHMS[keyId as KeyId];
    if (
      !definition ||
      definition.purpose !== "signature" ||
      !definition.implemented ||
      (definition.status !== "stable" && definition.status !== "experimental")
    )
      throw new TypeError("Not an enabled signature KeyId: " + keyId);
    if (!this.#account.hasKey(keyId as KeyId))
      throw new TypeError("Majik Key account does not contain the requested key: " + keyId);
    return Object.freeze({ id: this.#account.fingerprint, keyId });
  }
  #assertReference(reference: SigningKeyReference): KeyId {
    if (reference.id !== this.#account.fingerprint)
      throw new TypeError(
        "Signing key reference belongs to a different Majik Key account.",
      );
    const definition = KEY_ALGORITHMS[reference.keyId as KeyId];
    if (
      !definition ||
      definition.purpose !== "signature" ||
      !definition.implemented ||
      (definition.status !== "stable" && definition.status !== "experimental")
    )
      throw new TypeError(
        "Key is not an enabled signature key: " + reference.keyId,
      );
    if (!this.#account.hasKey(reference.keyId as KeyId))
      throw new TypeError("Majik Key account does not contain the requested key: " + reference.keyId);
    return reference.keyId as KeyId;
  }
  /** Return a detached public-key copy. */
  async getPublicKey(reference: SigningKeyReference): Promise<Uint8Array> {
    const keyId = this.#assertReference(reference);
    return Uint8Array.from(this.#account.getPublicKey(keyId));
  }
  /**
   * Run an operation against a temporary private-key copy and zeroize that copy.
   * The account-owned source buffer remains under Majik Key's custody.
   */
  async withPrivateKey<T>(
    reference: SigningKeyReference,
    use: (privateKey: Uint8Array) => Promise<T>,
  ): Promise<T> {
    const keyId = this.#assertReference(reference);
    if (this.#account.isLocked)
      throw new Error("MajikKey is locked. Unlock it before signing.");
    const accountBuffer = this.#account.getPrivateKey(keyId);
    const temporary = Uint8Array.from(accountBuffer);
    try {
      return await use(temporary);
    } finally {
      temporary.fill(0);
    }
  }
}


// Keep the key-custody adapter's public method surface stable at runtime.
Object.freeze(MajikKeyAdapter.prototype);
Object.freeze(MajikKeyAdapter);
