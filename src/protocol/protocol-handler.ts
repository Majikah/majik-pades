import type {
  PAdESSigner,
  PAdESSignOptions,
  PAdESSignResult,
  PAdESVerifyOptions,
  PAdESVerificationReport,
} from "./v1/types.js";
/** Versioned protocol implementation consumed by the public facade. */
export interface PAdESProtocolHandler {
  /** Stable positive protocol version; separate from package SemVer and ETSI edition. */ readonly version: number;
  /** Sign a PDF and return its updated bytes. */ sign(
    document: Uint8Array,
    signer: PAdESSigner,
    options: PAdESSignOptions,
  ): Promise<PAdESSignResult>;
  /** Verify all PDF signatures and return one report per signature. */ verify(
    document: Uint8Array,
    options?: PAdESVerifyOptions,
  ): Promise<readonly PAdESVerificationReport[]>;
}
