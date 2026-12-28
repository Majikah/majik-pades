import type { MajikKey } from "@majikah/majik-key";
import type { FileLike } from "@majikah/majik-signature";
import type {
  PAdESCertificateSigningRequest,
  PAdESCertificateSigningRequestOptions,
} from "../core/certificate/certificate-request.js";
import type {
  PAdESSignOptions,
  PAdESSignResult,
  PAdESVerifyOptions,
  PAdESVerificationReport,
  PAdESHybridSignOptions,
  PAdESHybridSignResult,
  PAdESHybridVerifyOptions,
  PAdESHybridVerificationReport,
  PAdESHybridSigner,
  PAdESHybridSignerOptions,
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
    signerOrAccount: MajikKey | PAdESHybridSigner,
    options: PAdESHybridSignOptions,
  ): Promise<PAdESHybridSignResult>;
  /** Create a signed PKCS#10 certificate request from one unlocked Majik Key slot. */
  createCertificateSigningRequest?(
    account: MajikKey,
    options: PAdESCertificateSigningRequestOptions,
  ): Promise<PAdESCertificateSigningRequest>;
  /** Bind issued Ed25519 and ML-DSA-65 certificates to one unlocked Majik Key account. */
  signerFromKey?(
    account: MajikKey,
    options: PAdESHybridSignerOptions,
  ): Promise<PAdESHybridSigner>;
  /** Verify both named component signatures of a MajikPAdES hybrid document. */
  verifyHybrid?(
    document: FileLike,
    options: PAdESHybridVerifyOptions,
  ): Promise<PAdESHybridVerificationReport>;
}
