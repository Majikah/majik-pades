import type { TsaProvider, TsaTransportOptions } from "./tsa-provider.js";

const RFC3161_REQUEST_MEDIA_TYPE = "application/timestamp-query";
const RFC3161_RESPONSE_MEDIA_TYPE = "application/timestamp-reply";
const DEFAULT_MAX_RESPONSE_BYTES = 1024 * 1024;

/** Options for the bounded HTTP RFC 3161 transport adapter. */
export interface HttpTsaProviderOptions {
  /** TSA endpoint URL. HTTPS is required unless allowInsecureHttp is explicitly enabled. */
  readonly endpoint: string;
  /** Maximum response size in octets; defaults to 1 MiB. */
  readonly maxResponseBytes?: number;
  /** Permit clear-text HTTP only for explicitly controlled development/test deployments. */
  readonly allowInsecureHttp?: boolean;
  /** Injectable fetch implementation for tests and controlled runtimes. */
  readonly fetcher?: typeof fetch;
}

/**
 * HTTP RFC 3161 transport.
 *
 * This adapter sends DER TimeStampReq bytes and returns a bounded DER
 * TimeStampResp. It does not trust response tokens; the PAdES service validates
 * imprint, nonce, policy, TSA CMS signature, TSA certificate purpose and trust.
 */
export class HttpTsaProvider implements TsaProvider {
  readonly #endpoint: string;
  readonly #maxResponseBytes: number;
  readonly #fetcher: typeof fetch;

  constructor(options: HttpTsaProviderOptions) {
    const endpoint = new URL(options.endpoint);
    if (endpoint.protocol !== "https:" &&
        !(options.allowInsecureHttp === true && endpoint.protocol === "http:")) {
      throw new TypeError("RFC 3161 TSA endpoint must use HTTPS.");
    }
    if (endpoint.username || endpoint.password || endpoint.hash) {
      throw new TypeError("RFC 3161 TSA endpoint must not contain credentials or a fragment.");
    }
    const maxResponseBytes = options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
    if (!Number.isSafeInteger(maxResponseBytes) ||
        maxResponseBytes < 1024 ||
        maxResponseBytes > 16 * 1024 * 1024) {
      throw new RangeError("RFC 3161 TSA maxResponseBytes must be between 1024 and 16777216.");
    }
    this.#endpoint = endpoint.toString();
    this.#maxResponseBytes = maxResponseBytes;
    this.#fetcher = options.fetcher ?? fetch;
    Object.freeze(this);
  }

  async timestamp(
    requestDer: Uint8Array,
    options: TsaTransportOptions,
  ): Promise<Uint8Array> {
    if (!(requestDer instanceof Uint8Array) ||
        requestDer.length === 0 ||
        requestDer.length > 1024 * 1024) {
      throw new RangeError("RFC 3161 TimeStampReq must be a non-empty DER value within 1 MiB.");
    }
    if (options.signal.aborted) {
      throw new DOMException("RFC 3161 TSA request was aborted.", "AbortError");
    }
    if (!Number.isSafeInteger(options.timeoutMs) || options.timeoutMs < 1) {
      throw new RangeError("RFC 3161 TSA timeoutMs must be a positive safe integer.");
    }

    const body = new ArrayBuffer(requestDer.length);
    new Uint8Array(body).set(requestDer);
    const response = await this.#fetcher(this.#endpoint, {
      method: "POST",
      headers: Object.freeze({
        "content-type": RFC3161_REQUEST_MEDIA_TYPE,
        accept: RFC3161_RESPONSE_MEDIA_TYPE,
      }),
      body,
      redirect: "error",
      signal: options.signal,
    });
    if (!response.ok) {
      throw new TypeError("RFC 3161 TSA returned HTTP " + response.status + ".");
    }
    const contentType = response.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase();
    if (contentType !== RFC3161_RESPONSE_MEDIA_TYPE) {
      throw new TypeError("RFC 3161 TSA response Content-Type must be application/timestamp-reply.");
    }
    const contentLength = response.headers.get("content-length");
    if (contentLength !== null) {
      const declaredLength = Number(contentLength);
      if (!Number.isSafeInteger(declaredLength) ||
          declaredLength < 1 ||
          declaredLength > this.#maxResponseBytes) {
        throw new RangeError("RFC 3161 TSA response exceeds maxResponseBytes.");
      }
    }
    if (!response.body) {
      throw new TypeError("RFC 3161 TSA response did not contain a body.");
    }

    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let totalLength = 0;
    try {
      while (true) {
        const result = await reader.read();
        if (result.done) break;
        const chunk = result.value;
        if (!(chunk instanceof Uint8Array)) {
          throw new TypeError("RFC 3161 TSA response stream yielded a non-byte chunk.");
        }
        totalLength += chunk.length;
        if (!Number.isSafeInteger(totalLength) || totalLength > this.#maxResponseBytes) {
          await reader.cancel("RFC 3161 TSA response exceeded maxResponseBytes.");
          throw new RangeError("RFC 3161 TSA response exceeded maxResponseBytes.");
        }
        chunks.push(new Uint8Array(chunk));
      }
    } finally {
      reader.releaseLock();
    }
    if (totalLength === 0) {
      throw new TypeError("RFC 3161 TSA response body is empty.");
    }
    const output = new Uint8Array(totalLength);
    let offset = 0;
    for (const chunk of chunks) {
      output.set(chunk, offset);
      offset += chunk.length;
    }
    return output;
  }
}
