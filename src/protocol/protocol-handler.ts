import type {
  PAdESSigner,
  PAdESSignOptions,
  PAdESSignResult,
  PAdESVerifyOptions,
  PAdESVerificationReport,
  PAdESHybridSigner,
  PAdESHybridSignOptions,
  PAdESHybridSignResult,
  PAdESHybridVerifyOptions,
  PAdESHybridVerificationReport,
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
  /** Create two serial PAdES signatures using the required Ed25519 and ML-DSA-65 slots. */
  signHybrid?(document: Uint8Array, signer: PAdESHybridSigner, options: PAdESHybridSignOptions): Promise<PAdESHybridSignResult>;
  /** Verify both named component signatures of a MajikPAdES hybrid document. */
  verifyHybrid?(document: Uint8Array, options: PAdESHybridVerifyOptions): Promise<PAdESHybridVerificationReport>;
}
