import type { TsaProvider, TsaTransportOptions } from "./tsa-provider.js";
import { SECURITY_LIMITS } from "../security/limits.js";

const RFC3161_REQUEST_MEDIA_TYPE = "application/timestamp-query";
const RFC3161_RESPONSE_MEDIA_TYPE = "application/timestamp-reply";
const DEFAULT_MAX_RESPONSE_BYTES = 1024 * 1024;

function readHttpTsaRecord(input: unknown, allowed: readonly string[], label: string): Readonly<Record<string, unknown>> {
  if (typeof input !== "object" || input === null || Array.isArray(input)) {
    throw new TypeError(label + " must be a plain object.");
  }
  let prototype: object | null;
  let descriptors: PropertyDescriptorMap;
  try {
    prototype = Object.getPrototypeOf(input) as object | null;
    descriptors = Object.getOwnPropertyDescriptors(input);
  } catch (error: unknown) {
    throw new TypeError(label + " could not be inspected safely.", { cause: error });
  }
  if (prototype !== Object.prototype && prototype !== null) {
    throw new TypeError(label + " must be a plain object.");
  }
  const values: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
  for (const key of Reflect.ownKeys(descriptors)) {
    if (typeof key !== "string" || !allowed.includes(key)) {
      throw new TypeError(label + " contains an unsupported property.");
    }
    const descriptor = descriptors[key];
    if (!descriptor || !("value" in descriptor)) {
      throw new TypeError(label + " must not contain accessors.");
    }
    values[key] = descriptor.value;
  }
  return Object.freeze(values);
}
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

  /**
   * Configure an HTTPS-first RFC 3161 timestamp transport.
   * @param rawOptions Endpoint, response bounds, timeout policy, and optional fetch implementation.
   */
  constructor(rawOptions: HttpTsaProviderOptions) {
    const options = readHttpTsaRecord(
      rawOptions,
      ["endpoint", "maxResponseBytes", "allowInsecureHttp", "fetcher"],
      "HTTP TSA options",
    );
    const endpointValue = options.endpoint;
    const allowInsecureHttp = options.allowInsecureHttp;
    if (
      typeof endpointValue !== "string" ||
      endpointValue.length === 0 ||
      endpointValue.length > SECURITY_LIMITS.maxTsaEndpointLength
    ) {
      throw new TypeError("RFC 3161 TSA endpoint must be a bounded non-empty URL string.");
    }

    let endpoint: URL;
    try {
      endpoint = new URL(endpointValue);
    } catch (error: unknown) {
      throw new TypeError("RFC 3161 TSA endpoint is not a valid absolute URL.", { cause: error });
    }

    if (
      endpoint.protocol !== "https:" &&
      !(allowInsecureHttp === true && endpoint.protocol === "http:")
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
      allowInsecureHttp !== undefined &&
      typeof allowInsecureHttp !== "boolean"
    ) {
      throw new TypeError("allowInsecureHttp must be a boolean.");
    }

    const maxResponseValue = options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
    const maxResponseBytes = maxResponseValue as number;
    if (
      !Number.isSafeInteger(maxResponseBytes) ||
      maxResponseBytes < 1024 ||
      maxResponseBytes > SECURITY_LIMITS.maxTsaResponseBytes
    ) {
      throw new RangeError("RFC 3161 TSA maxResponseBytes must be between 1024 and the package hard ceiling.");
    }
    const fetcherValue = options.fetcher ?? fetch;
    if (typeof fetcherValue !== "function") {
      throw new TypeError("RFC 3161 TSA fetcher must be a function.");
    }

    this.#endpoint = endpoint.toString();
    this.#maxResponseBytes = maxResponseBytes;
    this.#fetcher = fetcherValue as typeof fetch;
    Object.freeze(this);
  }

  /** Send one bounded timestamp query and collect the bounded timestamp reply. */
  async timestamp(
    requestDer: Uint8Array,
    rawOptions: TsaTransportOptions,
  ): Promise<Uint8Array> {
    const options = readHttpTsaRecord(
      rawOptions,
      ["timeoutMs", "signal"],
      "RFC 3161 TSA transport options",
    );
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
      (options.timeoutMs as number) < 1 ||
      (options.timeoutMs as number) > SECURITY_LIMITS.maxTsaTimeoutMs
    ) {
      throw new RangeError("RFC 3161 TSA transport requires a valid AbortSignal and timeout within the package hard limit.");
    }
    const externalSignal = options.signal as AbortSignal;
    const timeoutMs = options.timeoutMs as number;
    if (externalSignal.aborted) {
      throw externalSignal.reason ?? new DOMException("RFC 3161 TSA request was aborted.", "AbortError");
    }

    const controller = new AbortController();
    const relayAbort = (): void => {
      controller.abort(
        externalSignal.reason ??
          new DOMException("RFC 3161 TSA request was aborted.", "AbortError"),
      );
    };
    externalSignal.addEventListener("abort", relayAbort, { once: true });

    const timer = setTimeout(() => {
      controller.abort(
        new DOMException(
          "RFC 3161 TSA request timed out after " + timeoutMs + " milliseconds.",
          "TimeoutError",
        ),
      );
    }, timeoutMs);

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
    if (externalSignal.aborted) relayAbort();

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
      const contentEncoding = response.headers.get("content-encoding");
      if (
        contentEncoding !== null &&
        contentEncoding.trim().toLowerCase() !== "" &&
        contentEncoding.trim().toLowerCase() !== "identity"
      ) {
        throw new TypeError("RFC 3161 TSA response must not use content compression.");
      }

      const contentLength = response.headers.get("content-length");
      let declaredContentLength: number | undefined;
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
        declaredContentLength = declaredLength;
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
      if (declaredContentLength !== undefined && totalLength !== declaredContentLength) {
        throw new TypeError("RFC 3161 TSA response body length does not match Content-Length.");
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
      externalSignal.removeEventListener("abort", relayAbort);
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
