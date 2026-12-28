import type { AlgorithmIdentifier } from "./algorithm-identifiers.js";
import type { SigningKeyReference } from "./key-provider.js";
/** Low-level signature provider for DER-encoded CMS signed-attribute bytes. */
export interface SignatureProvider {
  /** Stable identifier, unique within a provider registry. */ readonly id: string;
  /** CMS/X.509 AlgorithmIdentifier used by this provider. */ readonly algorithm: AlgorithmIdentifier;
  /** Sign exactly the supplied bytes; do not canonicalize or wrap the message. */
  sign(
    message: Uint8Array,
    keyReference: SigningKeyReference,
  ): Promise<Uint8Array>;
  /** Verify exactly the supplied message bytes with the supplied public key. */
  verify(
    message: Uint8Array,
    signature: Uint8Array,
    publicKey: Uint8Array,
  ): Promise<boolean>;
}
