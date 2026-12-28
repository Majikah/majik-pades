import type { MajikKey } from "@majikah/majik-key";
import type { FileLike } from "@majikah/majik-signature";
import type {
  PAdESSignOptions,
  PAdESSignResult,
  PAdESVerifyOptions,
  PAdESVerificationReport,
  PAdESHybridSignOptions,
  PAdESHybridSignResult,
  PAdESHybridVerifyOptions,
  PAdESHybridVerificationReport,
} from "./v1/types.js";

/** Versioned protocol implementation consumed by the public facade. */
export interface PAdESProtocolHandler {
  /** Stable positive protocol version; separate from package SemVer and ETSI edition. */
  readonly version: number;
  /** Sign a supported file input using a directly supplied unlocked MajikKey account. */
  sign(
    document: FileLike,
    account: MajikKey,
    options: PAdESSignOptions,
  ): Promise<PAdESSignResult>;
  /** Verify all PDF signatures in a supported FileLike input. */
  verify(
    document: FileLike,
    options?: PAdESVerifyOptions,
  ): Promise<readonly PAdESVerificationReport[]>;
  /** Append two serial PAdES signatures using one account with both required key slots. */
  signHybrid?(
    document: FileLike,
    account: MajikKey,
    options: PAdESHybridSignOptions,
  ): Promise<PAdESHybridSignResult>;
  /** Verify both named component signatures of a MajikPAdES hybrid document. */
  verifyHybrid?(
    document: FileLike,
    options: PAdESHybridVerifyOptions,
  ): Promise<PAdESHybridVerificationReport>;
}
