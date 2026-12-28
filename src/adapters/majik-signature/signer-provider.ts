import { SIGNATURE_HANDLER_REGISTRY } from "@majikah/majik-signature";
import type {
  SignatureHandler,
  SignatureHandlerRegistry,
} from "@majikah/majik-signature";
import type {
  KeyProvider,
  SigningKeyReference,
} from "../../core/crypto/key-provider.js";
import { copyAlgorithmIdentifier } from "../../core/crypto/algorithm-identifiers.js";
import type { SignatureProvider } from "../../core/crypto/signer-provider.js";
import { AlgorithmIdentifierRegistry } from "../../core/crypto/algorithm-registry.js";

/** A single low-level Majik Signature handler bound to a key provider and standards mapping. */
class MajikHandlerProvider implements SignatureProvider {
  readonly id: string;
  readonly #handler: SignatureHandler;
  readonly #keys: KeyProvider;
  readonly #algorithm: ReturnType<AlgorithmIdentifierRegistry["resolveForKey"]>;
  /**
   * Bind a Majik Signature handler to one key provider and standards mapping.
   * @param handler Registered low-level signature handler.
   * @param keys Provider for the matching Majik Key references and public keys.
   * @param mapping CMS/X.509 algorithm mapping for the handler's key identifier.
   */
  constructor(
    handler: SignatureHandler,
    keys: KeyProvider,
    mapping: NonNullable<
      ReturnType<AlgorithmIdentifierRegistry["resolveForKey"]>
    >,
  ) {
    this.id = "majik-signature:" + handler.keyId;
    this.#handler = handler;
    this.#keys = keys;
    this.#algorithm = mapping;
    Object.freeze(this);
  }
  /** Return a detached AlgorithmIdentifier copy. */
  get algorithm() {
    if (!this.#algorithm) throw new TypeError("Missing algorithm mapping.");
    return copyAlgorithmIdentifier(this.#algorithm.signatureAlgorithm);
  }
  /** Sign the exact supplied CMS signed-attribute bytes through the scoped key provider. */
  async sign(
    message: Uint8Array,
    keyReference: SigningKeyReference,
  ): Promise<Uint8Array> {
    if (keyReference.keyId !== this.#handler.keyId)
      throw new TypeError(
        "Signing key algorithm does not match the selected SignatureHandler.",
      );
    return this.#keys.withPrivateKey(keyReference, async (privateKey) =>
      Uint8Array.from(await this.#handler.sign({ message, privateKey })),
    );
  }
  /** Verify exact message bytes with the low-level public handler. */
  async verify(
    message: Uint8Array,
    signature: Uint8Array,
    publicKey: Uint8Array,
  ): Promise<boolean> {
    return Boolean(
      await this.#handler.verify({ message, signature, publicKey }),
    );
  }
}

/** Compose public Majik Signature handlers with Majik Key custody and CMS/X.509 mappings. */
export class MajikSignatureAdapter {
  readonly #keys: KeyProvider;
  readonly #handlers: Pick<SignatureHandlerRegistry, "get" | "list">;
  readonly #mappings: AlgorithmIdentifierRegistry;
  /** @param keys Key custody adapter. @param mappings CMS/X.509 mappings. @param handlers Public handler registry. */
  constructor(
    keys: KeyProvider,
    mappings: AlgorithmIdentifierRegistry,
    handlers: Pick<
      SignatureHandlerRegistry,
      "get" | "list"
    > = SIGNATURE_HANDLER_REGISTRY,
  ) {
    this.#keys = keys;
    this.#handlers = handlers;
    this.#mappings = mappings;
    Object.freeze(this);
  }
  /** Resolve a handler-backed provider; returns undefined if there is no mapping or primitive. */
  get(keyId: string): SignatureProvider | undefined {
    const handler = this.#handlers.get(keyId);
    const mapping = this.#mappings.resolveForKey(keyId);
    if (!handler || !mapping) return undefined;
    if (mapping.keyId !== handler.keyId || handler.standard.length === 0)
      return undefined;
    return new MajikHandlerProvider(handler, this.#keys, mapping);
  }
  /** Resolve a required provider or fail closed. */
  require(keyId: string): SignatureProvider {
    const provider = this.get(keyId);
    if (!provider)
      throw new TypeError(
        "Majik Signature has no mapped public handler for " + keyId,
      );
    return provider;
  }
  /** Return providers for handlers with an explicit CMS/X.509 mapping. */
  list(): readonly SignatureProvider[] {
    const providers = this.#handlers.list().flatMap((handler) => {
      const provider = this.get(handler.keyId);
      return provider ? [provider] : [];
    });
    return Object.freeze(providers.sort((a, b) => a.id.localeCompare(b.id)));
  }
}


// Freeze adapter prototypes so methods cannot be replaced through shared instances.
Object.freeze(MajikHandlerProvider.prototype);
Object.freeze(MajikHandlerProvider);
Object.freeze(MajikSignatureAdapter.prototype);
Object.freeze(MajikSignatureAdapter);
