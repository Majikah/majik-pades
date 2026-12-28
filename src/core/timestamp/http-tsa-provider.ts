import type { TsaProvider, TsaTransportOptions } from "./tsa-provider.js";
import { SECURITY_LIMITS } from "../security/limits.js";

const RFC3161_REQUEST_MEDIA_TYPE = "application/timestamp-query";
const RFC3161_RESPONSE_MEDIA_TYPE = "application/timestamp-reply";
const DEFAULT_MAX_RESPONSE_BYTES = 1024 * 1024;

/** Options for the bounded HTTP RFC 3161 transport adapter. */
export interface HttpTsaProviderOptions {
  /** Explicit TSA endpoint URL. HTTPS is required unless insecure HTTP is explicitly enabled. */
  readonly endpoint: string;
  /** Maximum response size in octets; defaults to 1 MiB. */
  readonly maxResponseBytes?: number;
  /** Permit clear-text HTTP only for explicitly controlled development/test deployments. */
  readonly allowInsecureHttp?: boolean;
  /** Injectable fetch implementation for tests and controlled runtimes. */
  readonly fetcher?: typeof fetch;
}

/**
 * HTTP RFC 3161 transport with streamed response bounds and an enforced deadline.
 *
 * Redirects are rejected, credentials/fragments are forbidden, request and
 * response bytes are capped, and both fetch and body reads are raced against
 * the caller's AbortSignal and the local timeout. Token trust remains the
 * responsibility of the RFC 3161 validator and explicit trust policy.
 */
export class HttpTsaProvider implements TsaProvider {
  readonly #endpoint: string;
  readonly #maxResponseBytes: number;
  readonly #fetcher: typeof fetch;

  constructor(options: HttpTsaProviderOptions) {
    if (!options || typeof options !== "object") {
      throw new TypeError("HTTP TSA options are required.");
    }
    if (
      typeof options.endpoint !== "string" ||
      options.endpoint.length === 0 ||
      options.endpoint.length > SECURITY_LIMITS.maxTsaEndpointLength
    ) {
      throw new TypeError("RFC 3161 TSA endpoint must be a bounded non-empty URL string.");
    }

    let endpoint: URL;
    try {
      endpoint = new URL(options.endpoint);
    } catch (error: unknown) {
      throw new TypeError("RFC 3161 TSA endpoint is not a valid absolute URL.", { cause: error });
    }

    if (
      endpoint.protocol !== "https:" &&
      !(options.allowInsecureHttp === true && endpoint.protocol === "http:")
    ) {
      throw new TypeError("RFC 3161 TSA endpoint must use HTTPS.");
    }
    if (
      endpoint.username ||
      endpoint.password ||
      endpoint.hash ||
      endpoint.hostname.length === 0
    ) {
      throw new TypeError("RFC 3161 TSA endpoint must not contain credentials or a fragment.");
    }
    if (
      options.allowInsecureHttp !== undefined &&
      typeof options.allowInsecureHttp !== "boolean"
    ) {
      throw new TypeError("allowInsecureHttp must be a boolean.");
    }

    const maxResponseBytes = options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
    if (
      !Number.isSafeInteger(maxResponseBytes) ||
      maxResponseBytes < 1024 ||
      maxResponseBytes > SECURITY_LIMITS.maxTsaResponseBytes
    ) {
      throw new RangeError("RFC 3161 TSA maxResponseBytes must be between 1024 and the package hard ceiling.");
    }
    const fetcher = options.fetcher ?? fetch;
    if (typeof fetcher !== "function") {
      throw new TypeError("RFC 3161 TSA fetcher must be a function.");
    }

    this.#endpoint = endpoint.toString();
    this.#maxResponseBytes = maxResponseBytes;
    this.#fetcher = fetcher;
    Object.freeze(this);
  }

  /** Send one bounded timestamp query and collect the bounded timestamp reply. */
  async timestamp(
    requestDer: Uint8Array,
    options: TsaTransportOptions,
  ): Promise<Uint8Array> {
    if (
      !(requestDer instanceof Uint8Array) ||
      requestDer.length === 0 ||
      requestDer.length > SECURITY_LIMITS.maxTsaRequestBytes
    ) {
      throw new RangeError("RFC 3161 TimeStampReq must be non-empty Uint8Array data within the 1 MiB hard limit.");
    }
    if (
      !options ||
      !(options.signal instanceof AbortSignal) ||
      !Number.isSafeInteger(options.timeoutMs) ||
      options.timeoutMs < 1 ||
      options.timeoutMs > SECURITY_LIMITS.maxTsaTimeoutMs
    ) {
      throw new RangeError("RFC 3161 TSA transport requires a valid AbortSignal and timeout within the package hard limit.");
    }
    if (options.signal.aborted) {
      throw options.signal.reason ?? new DOMException("RFC 3161 TSA request was aborted.", "AbortError");
    }

    const controller = new AbortController();
    const relayAbort = (): void => {
      controller.abort(
        options.signal.reason ??
          new DOMException("RFC 3161 TSA request was aborted.", "AbortError"),
      );
    };
    options.signal.addEventListener("abort", relayAbort, { once: true });

    const timer = setTimeout(() => {
      controller.abort(
        new DOMException(
          "RFC 3161 TSA request timed out after " + options.timeoutMs + " milliseconds.",
          "TimeoutError",
        ),
      );
    }, options.timeoutMs);

    let rejectOnAbort: ((reason: unknown) => void) | undefined;
    const abortPromise = new Promise<never>((_resolve, reject) => {
      rejectOnAbort = reject;
    });
    const onAbort = (): void => {
      rejectOnAbort?.(
        controller.signal.reason ??
          new DOMException("RFC 3161 TSA request was aborted.", "AbortError"),
      );
    };
    controller.signal.addEventListener("abort", onAbort, { once: true });

    const awaitWithAbort = async <T>(operation: Promise<T>): Promise<T> =>
      Promise.race([operation, abortPromise]);

    let reader: ReadableStreamDefaultReader<Uint8Array> | undefined;
    let completed = false;
    try {
      const body = new ArrayBuffer(requestDer.length);
      new Uint8Array(body).set(requestDer);
      const response = await awaitWithAbort(
        Promise.resolve().then(() =>
          this.#fetcher(this.#endpoint, {
            method: "POST",
            headers: Object.freeze({
              "content-type": RFC3161_REQUEST_MEDIA_TYPE,
              accept: RFC3161_RESPONSE_MEDIA_TYPE,
            }),
            body,
            redirect: "error",
            signal: controller.signal,
          }),
        ),
      );

      if (
        !response ||
        typeof response.ok !== "boolean" ||
        !response.headers ||
        typeof response.headers.get !== "function"
      ) {
        throw new TypeError("RFC 3161 TSA fetcher returned an invalid response object.");
      }
      if (!response.ok) {
        throw new TypeError("RFC 3161 TSA returned HTTP " + response.status + ".");
      }

      const contentType = response.headers
        .get("content-type")
        ?.split(";")[0]
        ?.trim()
        .toLowerCase();
      if (contentType !== RFC3161_RESPONSE_MEDIA_TYPE) {
        throw new TypeError("RFC 3161 TSA response Content-Type must be application/timestamp-reply.");
      }

      const contentLength = response.headers.get("content-length");
      if (contentLength !== null) {
        if (!/^\d+$/.test(contentLength)) {
          throw new TypeError("RFC 3161 TSA Content-Length must be a decimal integer.");
        }
        const declaredLength = Number(contentLength);
        if (
          !Number.isSafeInteger(declaredLength) ||
          declaredLength < 1 ||
          declaredLength > this.#maxResponseBytes
        ) {
          throw new RangeError("RFC 3161 TSA response exceeds maxResponseBytes.");
        }
      }
      if (!response.body) {
        throw new TypeError("RFC 3161 TSA response did not contain a body.");
      }

      reader = response.body.getReader();
      const chunks: Uint8Array[] = [];
      let totalLength = 0;
      while (true) {
        const result = await awaitWithAbort(reader.read());
        if (result.done) break;
        const chunk: unknown = result.value;
        if (!(chunk instanceof Uint8Array)) {
          throw new TypeError("RFC 3161 TSA response stream yielded a non-byte chunk.");
        }
        if (chunks.length >= SECURITY_LIMITS.maxStreamChunks) {
          throw new RangeError("RFC 3161 TSA response exceeded the stream chunk limit.");
        }
        totalLength += chunk.byteLength;
        if (
          !Number.isSafeInteger(totalLength) ||
          totalLength > this.#maxResponseBytes
        ) {
          throw new RangeError("RFC 3161 TSA response exceeded maxResponseBytes.");
        }
        chunks.push(new Uint8Array(chunk));
      }
      completed = true;

      if (totalLength === 0) {
        throw new TypeError("RFC 3161 TSA response body is empty.");
      }
      const output = new Uint8Array(totalLength);
      let offset = 0;
      for (const chunk of chunks) {
        output.set(chunk, offset);
        offset += chunk.byteLength;
      }
      return output;
    } finally {
      clearTimeout(timer);
      options.signal.removeEventListener("abort", relayAbort);
      controller.signal.removeEventListener("abort", onAbort);
      if (reader) {
        if (!completed) {
          try {
            void reader.cancel("RFC 3161 TSA response was interrupted.").catch(() => undefined);
          } catch {
            // Preserve the original protocol, timeout, or transport error.
          }
        }
        try {
          reader.releaseLock();
        } catch {
          // A pending read may still hold the lock; cancellation is best-effort.
        }
      }
    }
  }
}

// Prevent prototype-level method replacement after module initialization.
Object.freeze(HttpTsaProvider.prototype);
Object.freeze(HttpTsaProvider);
