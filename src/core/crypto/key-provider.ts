/** Opaque, non-secret reference to key material managed by a provider. */
export interface SigningKeyReference {
  /** Provider-specific stable account/key reference. */ readonly id: string;
  /** Permanent algorithm identifier owned by Majik Key. */ readonly keyId: string;
}
/** Key custody boundary; raw private bytes are scoped to one asynchronous operation. */
export interface KeyProvider {
  /** Return a detached copy of the selected public-key bytes. */
  getPublicKey(reference: SigningKeyReference): Promise<Uint8Array>;
  /** Invoke an operation with temporary private-key bytes and wipe them afterwards. */
  withPrivateKey<T>(
    reference: SigningKeyReference,
    use: (privateKey: Uint8Array) => Promise<T>,
  ): Promise<T>;
}
