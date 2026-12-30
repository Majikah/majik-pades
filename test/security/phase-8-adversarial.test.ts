import { describe, expect, it, vi } from "vitest";
import { LibPdfBackend, type LibPdfLibrary } from "../../src/adapters/libpdf-core/pdf-backend.js";
import { resolveDerLimits } from "@majikah/majik-x509";
import { MajikKeyAdapter } from "../../src/adapters/majik-key/key-provider.js";
import { MajikSignatureAdapter } from "../../src/adapters/majik-signature/signer-provider.js";
import { SignatureProviderRegistry } from "../../src/core/crypto/provider-registry.js";
import { AlgorithmIdentifierRegistry } from "../../src/core/crypto/algorithm-registry.js";
import { StrictAsn1Codec } from "../../src/core/asn1/strict-codec.js";
import {
  createPdfByteRange,
  snapshotPreparedPdfSignature,
} from "../../src/core/pdf/byte-range.js";
import type { PreparedPdfSignature, PdfSignatureFieldOptions } from "../../src/core/pdf/types.js";
import { createPdfSignatureFieldOptions } from "../../src/core/utils/constructors.js";
import { base64ToBytes, bytesToBase64 } from "../../src/core/utils/base64.js";
import { collectBytes } from "../../src/core/utils/stream.js";
import { SECURITY_LIMITS } from "../../src/core/security/limits.js";
import { HttpTsaProvider, type HttpTsaProviderOptions } from "../../src/core/timestamp/http-tsa-provider.js";
import { ProtocolHandlerRegistry } from "../../src/protocol/protocol-registry.js";
import { MajikPAdESV1 } from "../../src/protocol/v1/handler.js";
import { PAdESBaselineService } from "../../src/core/pades/baseline-bb-service.js";
import { PAdESHybridSigningService } from "../../src/core/pades/hybrid-signing-service.js";
import { PAdESDocumentTimeStampService } from "../../src/core/pades/document-timestamp-service.js";
import type { CertificateProvider } from "../../src/core/certificate/certificate-provider.js";
import type { PdfBackend } from "../../src/core/pdf/pdf-backend.js";
import type { PAdESSigner, PAdESSignOptions, PAdESHybridSigner, PAdESHybridSignOptions } from "../../src/protocol/v1/types.js";
import { MajikPAdES } from "../../src/majik-pades.js";
import { MajikX509CertificateProvider, NodeX509CertificateProvider } from "../../src/adapters/majik-x509/certificate-provider.js";

describe("Phase 8 adversarial resource boundaries", () => {
  it("rejects utility byte limits above the package ceiling", () => {
    expect(() =>
      base64ToBytes("", SECURITY_LIMITS.maxUtilityBytes + 1),
    ).toThrow(/hard|ceiling|utility/i);
    expect(() =>
      bytesToBase64(new Uint8Array([1, 2, 3]), 2),
    ).toThrow(/maxBytes/);
  });

  it("rejects oversized Base64 before decoding and rejects non-canonical padding", () => {
    expect(() => base64ToBytes("AAAA", 2)).toThrow(/maxBytes/);
    expect(() => base64ToBytes("AA=A", 8)).toThrow(/canonical/);
    expect(() => base64ToBytes("A".repeat(64), 8)).toThrow(/maxBytes/);
  });

  it("bounds stream chunk count even when chunks contain no bytes", async () => {
    async function* emptyChunks(): AsyncGenerator<Uint8Array> {
      yield new Uint8Array();
      yield new Uint8Array();
      yield new Uint8Array();
    }
    await expect(collectBytes(emptyChunks(), 8, 2)).rejects.toThrow(/maxChunks/);
  });

  it("bounds streamed bytes before concatenating", async () => {
    async function* oversized(): AsyncGenerator<Uint8Array> {
      yield Uint8Array.of(1, 2);
      yield Uint8Array.of(3);
    }
    await expect(collectBytes(oversized(), 2, 4)).rejects.toThrow(/maxBytes/);
  });

  it("rejects PDF field accessors without invoking them", () => {
    let invoked = false;
    const input = {
      page: 0,
      rect: [0, 0, 10, 10],
    };
    Object.defineProperty(input, "name", {
      enumerable: true,
      get(): string {
        invoked = true;
        return "Signature1";
      },
    });
    expect(() =>
      createPdfSignatureFieldOptions(input as unknown as PdfSignatureFieldOptions),
    ).toThrow(/accessor/);
    expect(invoked).toBe(false);
  });

  it("rejects unknown and symbol properties on field options", () => {
    const input = {
      name: "Signature1",
      page: 0,
      rect: [0, 0, 10, 10],
      unexpected: true,
    };
    expect(() =>
      createPdfSignatureFieldOptions(input as unknown as PdfSignatureFieldOptions),
    ).toThrow(/unsupported property/);

    const withSymbol = {
      name: "Signature1",
      page: 0,
      rect: [0, 0, 10, 10],
      [Symbol("inject")]: true,
    };
    expect(() =>
      createPdfSignatureFieldOptions(withSymbol as unknown as PdfSignatureFieldOptions),
    ).toThrow(/unsupported property/);
  });

  it("rejects oversized field names and unreasonable rectangle coordinates", () => {
    expect(() =>
      createPdfSignatureFieldOptions({
        name: "S".repeat(SECURITY_LIMITS.maxPdfFieldNameLength + 1),
        page: 0,
        rect: [0, 0, 10, 10],
      }),
    ).toThrow(/bounded/);
    expect(() =>
      createPdfSignatureFieldOptions({
        name: "Signature1",
        page: 0,
        rect: [0, 0, SECURITY_LIMITS.maxPdfCoordinateMagnitude + 1, 10],
      }),
    ).toThrow(/bounded coordinates/);
    expect(() =>
      createPdfSignatureFieldOptions({
        name: "Signature1",
        page: SECURITY_LIMITS.maxPdfPages,
        rect: [0, 0, 10, 10],
      }),
    ).toThrow(/page-index/);
  });

  it("rejects PDF ByteRange operations above the hard document limit", () => {
    expect(() =>
      createPdfByteRange(
        SECURITY_LIMITS.maxPdfDocumentBytes + 1,
        { start: 8, end: 16 },
      ),
    ).toThrow(/hard document byte ceiling/);
  });

  it("rejects an untrusted prepared PDF signature snapshot", () => {
    const document = new Uint8Array(64);
    const invalid: PreparedPdfSignature = {
      document,
      byteRange: [0, 8, 16, 48],
      contentsOffset: 8,
      contentsCapacity: SECURITY_LIMITS.maxPdfContentsBytes + 1,
      fieldName: "Signature1",
      revision: 1,
    };
    expect(() => snapshotPreparedPdfSignature(invalid)).toThrow(/metadata/);
  });

  it("does not allow caller PDF or DER limits to raise hard parser ceilings", () => {
    expect(() =>
      new LibPdfBackend(
        {} as unknown as LibPdfLibrary,
        { maxDocumentBytes: SECURITY_LIMITS.maxPdfDocumentBytes + 1 },
      ),
    ).toThrow(/not exceeding/);
    expect(() =>
      new LibPdfBackend(
        {} as unknown as LibPdfLibrary,
        { maxPages: SECURITY_LIMITS.maxPdfPages + 1 },
      ),
    ).toThrow(/not exceeding/);
    expect(() =>
      resolveDerLimits({
        maxInputBytes: SECURITY_LIMITS.maxX509CertificateBytes + 1,
        maxDepth: 8,
        maxNodes: 100,
        maxValueBytes: 1024,
      }),
    ).toThrow(/cannot exceed/);
  });

  it("rejects a signing options getter before certificate or PDF providers are called", async () => {
    const pdf = {
      inspect: vi.fn<PdfBackend["inspect"]>(),
      prepareIncrementalSignature: vi.fn<PdfBackend["prepareIncrementalSignature"]>(),
      embedSignature: vi.fn<PdfBackend["embedSignature"]>(),
    } as unknown as PdfBackend;
    const certificates = {
      inspect: vi.fn<CertificateProvider["inspect"]>(),
      matchesPublicKey: vi.fn<CertificateProvider["matchesPublicKey"]>(),
    } as unknown as CertificateProvider;
    const service = new PAdESBaselineService(pdf, certificates);
    let getterInvoked = false;
    const options = Object.defineProperty({}, "profile", {
      enumerable: true,
      get(): string {
        getterInvoked = true;
        return "B-B";
      },
    }) as PAdESSignOptions;

    await expect(
      service.sign(
        Uint8Array.of(0x25, 0x50, 0x44, 0x46),
        {} as unknown as PAdESSigner,
        options,
      ),
    ).rejects.toThrow(/accessor/);
    expect(getterInvoked).toBe(false);
    expect(certificates.inspect).not.toHaveBeenCalled();
    expect(pdf.prepareIncrementalSignature).not.toHaveBeenCalled();
  });

  it("rejects PDF inspection snapshots with accessor-backed fields without invoking getters", async () => {
    let getterInvoked = false;
    const inspection = {
      pdfVersion: "1.7",
      byteLength: 4,
      revisionCount: 1,
      encrypted: false,
      signatures: [],
    };
    Object.defineProperty(inspection, "fields", {
      enumerable: true,
      get(): readonly PdfSignatureFieldOptions[] {
        getterInvoked = true;
        return [];
      },
    });
    const pdf = {
      inspect: vi.fn<PdfBackend["inspect"]>(async () =>
        inspection as unknown as Awaited<ReturnType<PdfBackend["inspect"]>>
      ),
      prepareIncrementalSignature: vi.fn<PdfBackend["prepareIncrementalSignature"]>(),
      embedSignature: vi.fn<PdfBackend["embedSignature"]>(),
    } as unknown as PdfBackend;
    const certificates = {
      inspect: vi.fn<CertificateProvider["inspect"]>(),
      matchesPublicKey: vi.fn<CertificateProvider["matchesPublicKey"]>(),
    } as unknown as CertificateProvider;
    const service = new PAdESBaselineService(pdf, certificates);

    await expect(
      service.verify(Uint8Array.of(0x25, 0x50, 0x44, 0x46)),
    ).rejects.toThrow(/accessor/);
    expect(getterInvoked).toBe(false);
  });

  it("rejects certificate metadata accessors before key access or PDF mutation", async () => {
    const pdf = {
      inspect: vi.fn<PdfBackend["inspect"]>(),
      prepareIncrementalSignature: vi.fn<PdfBackend["prepareIncrementalSignature"]>(),
      embedSignature: vi.fn<PdfBackend["embedSignature"]>(),
    } as unknown as PdfBackend;
    let getterInvoked = false;
    const maliciousMetadata = Object.defineProperty({}, "subject", {
      enumerable: true,
      get(): string {
        getterInvoked = true;
        return "CN=Injected";
      },
    });
    const certificates = {
      inspect: vi.fn<CertificateProvider["inspect"]>(async () =>
        maliciousMetadata as unknown as Awaited<ReturnType<CertificateProvider["inspect"]>>
      ),
      matchesPublicKey: vi.fn<CertificateProvider["matchesPublicKey"]>(),
    } as unknown as CertificateProvider;
    const getPublicKey = vi.fn<PAdESSigner["keyProvider"]["getPublicKey"]>();
    const service = new PAdESBaselineService(pdf, certificates);
    const signer = {
      certificate: Uint8Array.of(0x30, 0x00),
      provider: {
        id: "test-provider",
        algorithm: { oid: "1.3.101.112" },
        sign: vi.fn<PAdESSigner["provider"]["sign"]>(),
        verify: vi.fn<PAdESSigner["provider"]["verify"]>(),
      },
      keyReference: { id: "test-account", keyId: "ed25519" },
      keyProvider: {
        getPublicKey,
        withPrivateKey: vi.fn<PAdESSigner["keyProvider"]["withPrivateKey"]>(),
      },
    } as unknown as PAdESSigner;

    await expect(
      service.sign(
        Uint8Array.of(0x25, 0x50, 0x44, 0x46),
        signer,
        {
          profile: "B-B",
          field: { name: "Signature1", page: 0, rect: [0, 0, 100, 40] },
        },
      ),
    ).rejects.toThrow(/accessor/);

    expect(getterInvoked).toBe(false);
    expect(getPublicKey).not.toHaveBeenCalled();
    expect(pdf.prepareIncrementalSignature).not.toHaveBeenCalled();
    expect(pdf.embedSignature).not.toHaveBeenCalled();
  });

  it("rejects a hybrid option getter before PDF or certificate providers are called", async () => {
    const pdf = {
      inspect: vi.fn<PdfBackend["inspect"]>(),
      prepareIncrementalSignature: vi.fn<PdfBackend["prepareIncrementalSignature"]>(),
      embedSignature: vi.fn<PdfBackend["embedSignature"]>(),
    } as unknown as PdfBackend;
    const certificates = {
      inspect: vi.fn<CertificateProvider["inspect"]>(),
      matchesPublicKey: vi.fn<CertificateProvider["matchesPublicKey"]>(),
    } as unknown as CertificateProvider;
    const service = new PAdESHybridSigningService(pdf, certificates);
    let getterInvoked = false;
    const options = Object.defineProperty({}, "ed25519", {
      enumerable: true,
      get(): PAdESSignOptions {
        getterInvoked = true;
        throw new Error("unexpected getter execution");
      },
    }) as PAdESHybridSignOptions;

    await expect(
      service.sign(
        Uint8Array.of(0x25, 0x50, 0x44, 0x46),
        {} as unknown as PAdESHybridSigner,
        options,
      ),
    ).rejects.toThrow(/accessor/);
    expect(getterInvoked).toBe(false);
    expect(certificates.inspect).not.toHaveBeenCalled();
    expect(pdf.prepareIncrementalSignature).not.toHaveBeenCalled();
  });

  it("rejects HTTP TSA constructor accessors without invoking them", () => {
    let invoked = false;
    const options = Object.defineProperty({}, "endpoint", {
      enumerable: true,
      get(): string {
        invoked = true;
        return "https://tsa.example.test/timestamp";
      },
    }) as HttpTsaProviderOptions;

    expect(() => new HttpTsaProvider(options)).toThrow(/accessor/);
    expect(invoked).toBe(false);
  });

  it("rejects HTTP TSA transport option accessors without invoking them", async () => {
    const provider = new HttpTsaProvider({
      endpoint: "https://tsa.example.test/timestamp",
      fetcher: async () => {
        throw new Error("fetch must not be called");
      },
    });
    let invoked = false;
    const options = Object.defineProperty(
      { timeoutMs: 100, signal: new AbortController().signal },
      "timeoutMs",
      {
        enumerable: true,
        get(): number {
          invoked = true;
          return 100;
        },
      },
    );

    await expect(
      provider.timestamp(Uint8Array.of(0x30, 0x00), options),
    ).rejects.toThrow(/accessor/);
    expect(invoked).toBe(false);
  });

  it("rejects baseline constructor option accessors without invoking them", () => {
    let invoked = false;
    const options = Object.defineProperty({}, "now", {
      enumerable: true,
      get(): () => Date {
        invoked = true;
        return () => new Date();
      },
    }) as NonNullable<ConstructorParameters<typeof PAdESBaselineService>[2]>;

    expect(() =>
      new PAdESBaselineService(
        {} as unknown as PdfBackend,
        {} as unknown as CertificateProvider,
        options,
      ),
    ).toThrow(/accessor/);
    expect(invoked).toBe(false);
  });

  it("rejects PDF backend method accessors when snapshotting dependencies", () => {
    let invoked = false;
    const pdf = Object.defineProperty({}, "inspect", {
      enumerable: true,
      get(): PdfBackend["inspect"] {
        invoked = true;
        return async () => {
          throw new Error("unexpected PDF inspection");
        };
      },
    }) as unknown as PdfBackend;
    const certificates = {
      inspect: vi.fn<CertificateProvider["inspect"]>(),
      matchesPublicKey: vi.fn<CertificateProvider["matchesPublicKey"]>(),
    } as unknown as CertificateProvider;

    expect(() => new PAdESBaselineService(pdf, certificates)).toThrow(/accessor/);
    expect(invoked).toBe(false);
  });

  it("enforces HTTP TSA deadlines when fetch never resolves", async () => {
    const provider = new HttpTsaProvider({
      endpoint: "https://tsa.example.test/timestamp",
      fetcher: async () => new Promise<Response>(() => undefined),
    });
    await expect(
      provider.timestamp(Uint8Array.of(0x30, 0x00), {
        timeoutMs: 15,
        signal: new AbortController().signal,
      }),
    ).rejects.toThrow(/timed out/i);
  });

  it("enforces HTTP TSA deadlines while reading a stalled response body", async () => {
    const provider = new HttpTsaProvider({
      endpoint: "https://tsa.example.test/timestamp",
      fetcher: async () =>
        new Response(
          new ReadableStream<Uint8Array>({
            pull(): Promise<void> {
              return new Promise<void>(() => undefined);
            },
          }),
          {
            status: 200,
            headers: { "content-type": "application/timestamp-reply" },
          },
        ),
    });
    await expect(
      provider.timestamp(Uint8Array.of(0x30, 0x00), {
        timeoutMs: 20,
        signal: new AbortController().signal,
      }),
    ).rejects.toThrow(/timed out/i);
  });
});

describe("Phase 8 runtime hardening", () => {
  it("freezes security-sensitive implementation prototypes and constructors", () => {
    const constructors: readonly object[] = [
      LibPdfBackend,
      MajikKeyAdapter,
      MajikSignatureAdapter,
      SignatureProviderRegistry,
      AlgorithmIdentifierRegistry,
      StrictAsn1Codec,
      MajikX509CertificateProvider,
      HttpTsaProvider,
      ProtocolHandlerRegistry,
      MajikPAdESV1,
      PAdESBaselineService,
      PAdESHybridSigningService,
      PAdESDocumentTimeStampService,
      MajikPAdES,
    ];
    for (const constructor of constructors) {
      expect(Object.isFrozen(constructor)).toBe(true);
    }

    const prototypes: readonly object[] = [
      LibPdfBackend.prototype,
      MajikKeyAdapter.prototype,
      MajikSignatureAdapter.prototype,
      SignatureProviderRegistry.prototype,
      AlgorithmIdentifierRegistry.prototype,
      StrictAsn1Codec.prototype,
      NodeX509CertificateProvider.prototype,
      HttpTsaProvider.prototype,
      ProtocolHandlerRegistry.prototype,
      MajikPAdESV1.prototype,
      PAdESBaselineService.prototype,
      PAdESHybridSigningService.prototype,
      PAdESDocumentTimeStampService.prototype,
      MajikPAdES.prototype,
    ];
    for (const prototype of prototypes) {
      expect(Object.isFrozen(prototype)).toBe(true);
    }
  });
});
