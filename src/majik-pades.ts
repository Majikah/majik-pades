import type { MajikKey } from "@majikah/majik-key";
import type { FileLike } from "@majikah/majik-signature";
import type {
  PAdESCertificateSigningRequest,
  PAdESCertificateSigningRequestOptions,
} from "./core/certificate/certificate-request.js";
import { MAJIK_PADES_PROTOCOL_VERSION } from "./core/constants.js";
import { ProtocolHandlerRegistry } from "./protocol/protocol-registry.js";
import type { PAdESProtocolHandler } from "./protocol/protocol-handler.js";
import { MajikPAdESV1 } from "./protocol/v1/handler.js";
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
} from "./protocol/v1/types.js";

/** Default immutable protocol registry. */
export const PADES_PROTOCOL_REGISTRY = new ProtocolHandlerRegistry([
  new MajikPAdESV1(),
]);

/**
 * Public protocol-versioned PAdES facade.
 *
 * High-level methods accept FileLike and MajikKey directly. Signing requires
 * an unlocked account, an eligible key/handler/mapping combination, and a
 * matching X.509 signer certificate.
 */
export class MajikPAdES {
  /** Current wire-protocol version. */
  static readonly currentProtocolVersion = MAJIK_PADES_PROTOCOL_VERSION;
  readonly #handler: PAdESProtocolHandler;

  /**
   * @param protocolVersion Protocol version; defaults to the current version.
   * @param registry Immutable registry injection point for alternate versions and tests.
   */
  constructor(
    protocolVersion: number = MAJIK_PADES_PROTOCOL_VERSION,
    registry: ProtocolHandlerRegistry = PADES_PROTOCOL_REGISTRY,
  ) {
    this.#handler = registry.require(protocolVersion);
    Object.freeze(this);
  }

  /** Sign a PDF or FileLike input using an unlocked MajikKey account. */
  static sign(
    document: FileLike,
    account: MajikKey,
    options: PAdESSignOptions,
  ): Promise<PAdESSignResult> {
    return new MajikPAdES().sign(document, account, options);
  }

  /** Verify all PAdES signatures found in the supplied PDF or FileLike input. */
  static verify(
    document: FileLike,
    options?: PAdESVerifyOptions,
  ): Promise<readonly PAdESVerificationReport[]> {
    return new MajikPAdES().verify(document, options);
  }

  /** Create the explicit serial Ed25519 + ML-DSA-65 workflow from one MajikKey account. */
  static createCertificateSigningRequest(
    account: MajikKey,
    options: PAdESCertificateSigningRequestOptions,
  ): Promise<PAdESCertificateSigningRequest> {
    return new MajikPAdES().createCertificateSigningRequest(account, options);
  }

  /** Bind CA-issued component certificates to the account without exporting private-key bytes. */
  static signerFromKey(
    account: MajikKey,
    options: PAdESHybridSignerOptions,
  ): Promise<PAdESHybridSigner> {
    return new MajikPAdES().signerFromKey(account, options);
  }

  /**
   * Create the two-revision Ed25519 + ML-DSA-65 PAdES workflow.
   * @param document PDF bytes or another supported FileLike input.
   * @param signerOrAccount Unlocked Majik Key account or a signer returned by signerFromKey().
   * @param options Per-component profile, field placement, and optional timestamp settings.
   */
  static signHybrid(
    document: FileLike,
    signerOrAccount: MajikKey | PAdESHybridSigner,
    options: PAdESHybridSignOptions,
  ): Promise<PAdESHybridSignResult> {
    return new MajikPAdES().signHybrid(document, signerOrAccount, options);
  }

  /** Verify both required component signatures of a MajikPAdES hybrid document. */
  static verifyHybrid(
    document: FileLike,
    options: PAdESHybridVerifyOptions,
  ): Promise<PAdESHybridVerificationReport> {
    return new MajikPAdES().verifyHybrid(document, options);
  }

  /** Delegate signing to the selected protocol handler. */
  sign(
    document: FileLike,
    account: MajikKey,
    options: PAdESSignOptions,
  ): Promise<PAdESSignResult> {
    return this.#handler.sign(document, account, options);
  }

  /** Delegate verification to the selected protocol handler. */
  verify(
    document: FileLike,
    options?: PAdESVerifyOptions,
  ): Promise<readonly PAdESVerificationReport[]> {
    return this.#handler.verify(document, options);
  }

  /** Create a signed PKCS#10 request from one key in an unlocked Majik Key account. */
  createCertificateSigningRequest(
    account: MajikKey,
    options: PAdESCertificateSigningRequestOptions,
  ): Promise<PAdESCertificateSigningRequest> {
    const createRequest = this.#handler.createCertificateSigningRequest;
    if (!createRequest) {
      return Promise.reject(
        new Error("The selected PAdES protocol handler does not support PKCS#10 requests."),
      );
    }
    return createRequest.call(this.#handler, account, options);
  }

  /** Bind the two component certificates to an unlocked account without exporting private keys. */
  signerFromKey(
    account: MajikKey,
    options: PAdESHybridSignerOptions,
  ): Promise<PAdESHybridSigner> {
    const signerFromKey = this.#handler.signerFromKey;
    if (!signerFromKey) {
      return Promise.reject(
        new Error("The selected PAdES protocol handler does not support hybrid signer creation."),
      );
    }
    return signerFromKey.call(this.#handler, account, options);
  }

  /** Delegate hybrid signing using an account or a pre-bound signer handle. */
  signHybrid(
    document: FileLike,
    signerOrAccount: MajikKey | PAdESHybridSigner,
    options: PAdESHybridSignOptions,
  ): Promise<PAdESHybridSignResult> {
    const signHybrid = this.#handler.signHybrid;
    if (!signHybrid) {
      return Promise.reject(
        new Error("The selected PAdES protocol handler does not support hybrid signing."),
      );
    }
    return signHybrid.call(this.#handler, document, signerOrAccount, options);
  }

  /** Delegate verification of both required hybrid component signatures. */
  verifyHybrid(
    document: FileLike,
    options: PAdESHybridVerifyOptions,
  ): Promise<PAdESHybridVerificationReport> {
    const verifyHybrid = this.#handler.verifyHybrid;
    if (!verifyHybrid) {
      return Promise.reject(
        new Error("The selected PAdES protocol handler does not support hybrid verification."),
      );
    }
    return verifyHybrid.call(this.#handler, document, options);
  }
}

Object.freeze(MajikPAdES.prototype);
Object.freeze(MajikPAdES);
