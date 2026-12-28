import { describe, expect, it } from "vitest";
import { HttpTsaProvider } from "../../../src/core/timestamp/http-tsa-provider.js";

describe("HttpTsaProvider", () => {
  it("posts a DER request over HTTPS and returns the bounded timestamp reply", async () => {
    const request = Uint8Array.of(0x30, 0x03, 0x02, 0x01, 0x01);
    const reply = Uint8Array.of(0x30, 0x03, 0x02, 0x01, 0x00);
    let called = false;
    const fetcher: typeof fetch = async (_input, init) => {
      called = true;
      expect(init?.method).toBe("POST");
      expect(init?.redirect).toBe("error");
      expect(init?.headers).toEqual({
        "content-type": "application/timestamp-query",
        accept: "application/timestamp-reply",
      });
      expect(init?.body).toBeInstanceOf(ArrayBuffer);
      expect(new Uint8Array(init?.body as ArrayBuffer)).toEqual(request);
      return new Response(reply, {
        status: 200,
        headers: { "content-type": "application/timestamp-reply" },
      });
    };
    const provider = new HttpTsaProvider({
      endpoint: "https://tsa.example.test/timestamp",
      maxResponseBytes: 1024,
      fetcher,
    });
    const response = await provider.timestamp(request, {
      timeoutMs: 5000,
      signal: new AbortController().signal,
    });

    expect(called).toBe(true);
    expect(response).toEqual(reply);
  });

  it("requires HTTPS unless clear-text transport is explicitly enabled", () => {
    expect(
      () =>
        new HttpTsaProvider({
          endpoint: "http://tsa.example.test/timestamp",
        }),
    ).toThrow(/HTTPS/);
    expect(
      () =>
        new HttpTsaProvider({
          endpoint: "http://tsa.example.test/timestamp",
          allowInsecureHttp: true,
        }),
    ).not.toThrow();
  });

  it("rejects wrong media types and non-success HTTP statuses", async () => {
    const wrongContentType = new HttpTsaProvider({
      endpoint: "https://tsa.example.test/timestamp",
      fetcher: async () =>
        new Response(new Uint8Array([1]), {
          status: 200,
          headers: { "content-type": "application/octet-stream" },
        }),
    });
    await expect(
      wrongContentType.timestamp(Uint8Array.of(1), {
        timeoutMs: 5000,
        signal: new AbortController().signal,
      }),
    ).rejects.toThrow(/Content-Type/);

    const rejected = new HttpTsaProvider({
      endpoint: "https://tsa.example.test/timestamp",
      fetcher: async () => new Response(null, { status: 503 }),
    });
    await expect(
      rejected.timestamp(Uint8Array.of(1), {
        timeoutMs: 5000,
        signal: new AbortController().signal,
      }),
    ).rejects.toThrow(/HTTP 503/);
  });

  it("enforces a streamed response size limit", async () => {
    const provider = new HttpTsaProvider({
      endpoint: "https://tsa.example.test/timestamp",
      maxResponseBytes: 1024,
      fetcher: async () =>
        new Response(
          new ReadableStream<Uint8Array>({
            start(controller) {
              controller.enqueue(new Uint8Array(700));
              controller.enqueue(new Uint8Array(400));
              controller.close();
            },
          }),
          {
            status: 200,
            headers: { "content-type": "application/timestamp-reply" },
          },
        ),
    });
    await expect(
      provider.timestamp(Uint8Array.of(1), {
        timeoutMs: 5000,
        signal: new AbortController().signal,
      }),
    ).rejects.toThrow(/maxResponseBytes/);
  });
});
