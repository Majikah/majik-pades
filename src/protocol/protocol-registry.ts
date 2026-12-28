import { MajikPAdESError, ProtocolNotFoundError } from "../core/errors.js";
import type { PAdESProtocolHandler } from "./protocol-handler.js";
/** Immutable registry of protocol handler snapshots. */
export class ProtocolHandlerRegistry {
  readonly #handlers: ReadonlyMap<number, PAdESProtocolHandler>;
  /** @param handlers Non-empty collection of unique positive protocol versions. */
  constructor(handlers: readonly PAdESProtocolHandler[]) {
    if (handlers.length === 0)
      throw new MajikPAdESError(
        "ERR_INVALID_ARGUMENT",
        "At least one protocol handler is required.",
      );
    const map = new Map<number, PAdESProtocolHandler>();
    for (const handler of handlers) {
      if (
        !handler ||
        !Number.isSafeInteger(handler.version) ||
        handler.version < 1 ||
        typeof handler.sign !== "function" ||
        typeof handler.verify !== "function" ||
        (handler.signHybrid !== undefined && typeof handler.signHybrid !== "function") ||
        (handler.createCertificateSigningRequest !== undefined &&
          typeof handler.createCertificateSigningRequest !== "function") ||
        (handler.signerFromKey !== undefined &&
          typeof handler.signerFromKey !== "function") ||
        (handler.verifyHybrid !== undefined && typeof handler.verifyHybrid !== "function")
      )
        throw new MajikPAdESError(
          "ERR_INVALID_ARGUMENT",
          "Protocol versions must be positive safe integers.",
        );
      if (map.has(handler.version))
        throw new MajikPAdESError(
          "ERR_DUPLICATE_PROTOCOL",
          "Duplicate PAdES protocol version: " + handler.version,
        );
      const sign: PAdESProtocolHandler["sign"] = handler.sign.bind(handler);
      const verify: PAdESProtocolHandler["verify"] =
        handler.verify.bind(handler);
      const createCertificateSigningRequest =
        handler.createCertificateSigningRequest?.bind(handler);
      const signerFromKey = handler.signerFromKey?.bind(handler);
      const signHybrid = handler.signHybrid?.bind(handler);
      const verifyHybrid = handler.verifyHybrid?.bind(handler);
      const snapshot: PAdESProtocolHandler = Object.freeze({
        version: handler.version,
        sign,
        verify,
        ...(createCertificateSigningRequest === undefined
          ? {}
          : { createCertificateSigningRequest }),
        ...(signerFromKey === undefined ? {} : { signerFromKey }),
        ...(signHybrid === undefined ? {} : { signHybrid }),
        ...(verifyHybrid === undefined ? {} : { verifyHybrid }),
      });
      map.set(handler.version, snapshot);
    }
    this.#handlers = map;
    Object.freeze(this);
  }
  /** Look up a handler without throwing. */
  get(version: number): PAdESProtocolHandler | undefined {
    return this.#handlers.get(version);
  }
  /** Resolve a handler or throw a typed error. */
  require(version: number): PAdESProtocolHandler {
    const h = this.get(version);
    if (!h) throw new ProtocolNotFoundError(version);
    return h;
  }
  /** Return a frozen handler snapshot ordered by protocol version. */
  list(): readonly PAdESProtocolHandler[] {
    return Object.freeze(
      [...this.#handlers.values()].sort((a, b) => a.version - b.version),
    );
  }
}


Object.freeze(ProtocolHandlerRegistry.prototype);
Object.freeze(ProtocolHandlerRegistry);
