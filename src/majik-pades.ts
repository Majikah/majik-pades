import { MAJIK_PADES_PROTOCOL_VERSION } from "./core/constants.js";
import { ProtocolHandlerRegistry } from "./protocol/protocol-registry.js";
import type { PAdESProtocolHandler } from "./protocol/protocol-handler.js";
import { MajikPAdESV1 } from "./protocol/v1/handler.js";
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
} from "./protocol/v1/types.js";
/** Default immutable protocol registry; V1 currently returns unsupported-operation errors. */
export const PADES_PROTOCOL_REGISTRY = new ProtocolHandlerRegistry([
  new MajikPAdESV1(),
]);
/** Public protocol-versioned facade; every operation delegates to the selected handler. */
export class MajikPAdES {
  /** Current wire-protocol version. */ static readonly currentProtocolVersion =
    MAJIK_PADES_PROTOCOL_VERSION;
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
  /** Delegate PDF signing to the selected protocol handler. */
  sign(
    document: Uint8Array,
    signer: PAdESSigner,
    options: PAdESSignOptions,
  ): Promise<PAdESSignResult> {
    return this.#handler.sign(document, signer, options);
  }
  /** Delegate PDF verification to the selected protocol handler. */
  verify(
    document: Uint8Array,
    options?: PAdESVerifyOptions,
  ): Promise<readonly PAdESVerificationReport[]> {
    return this.#handler.verify(document, options);
  }
  /** Delegate serial Ed25519 + ML-DSA-65 hybrid signing to the selected protocol handler. */
  signHybrid(
    document: Uint8Array,
    signer: PAdESHybridSigner,
    options: PAdESHybridSignOptions,
  ): Promise<PAdESHybridSignResult> {
    return this.#handler.signHybrid(document, signer, options);
  }
  /** Delegate verification of both required hybrid component signatures. */
  verifyHybrid(
    document: Uint8Array,
    options: PAdESHybridVerifyOptions,
  ): Promise<PAdESHybridVerificationReport> {
    return this.#handler.verifyHybrid(document, options);
  }
}
