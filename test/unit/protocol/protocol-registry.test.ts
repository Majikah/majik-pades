import { describe, expect, it, vi } from "vitest";
import { KeyId, type MajikKey } from "@majikah/majik-key";
import { ProtocolHandlerRegistry } from "../../../src/protocol/protocol-registry.js";
import type { PAdESProtocolHandler } from "../../../src/protocol/protocol-handler.js";
import type { PAdESCertificateSigningRequestOptions } from "../../../src/core/certificate/certificate-request.js";
import type { PAdESHybridSignerOptions } from "../../../src/protocol/v1/types.js";

function handler(version: number): PAdESProtocolHandler {
  return {
    version,
    sign: vi.fn(async () => ({
      document: new Uint8Array([1]),
      profile: "B-B" as const,
      signatureFieldName: "Signature1",
      signatureAlgorithm: { oid: "1.3.101.112" },
      digestAlgorithm: { oid: "2.16.840.1.101.3.4.2.3" },
      revision: 1,
    })),
    verify: vi.fn(async () => []),
  };
}

describe("ProtocolHandlerRegistry", () => {
  it("rejects an empty registry and duplicate versions", () => {
    expect(() => new ProtocolHandlerRegistry([])).toThrow(/At least one/);
    expect(() => new ProtocolHandlerRegistry([handler(1), handler(1)])).toThrow(
      /Duplicate/,
    );
  });
  it("returns deterministic, immutable snapshots", () => {
    const registry = new ProtocolHandlerRegistry([handler(2), handler(1)]);
    expect(registry.list().map((h) => h.version)).toEqual([1, 2]);
    expect(Object.isFrozen(registry.list())).toBe(true);
    expect(Object.isFrozen(registry.require(1))).toBe(true);
  });
  it("preserves certificate-request and hybrid-signer capabilities in immutable snapshots", async () => {
    const requestError = new Error("CSR capability reached.");
    const signerError = new Error("Hybrid signer capability reached.");
    const createCertificateSigningRequest = vi.fn<
      NonNullable<PAdESProtocolHandler["createCertificateSigningRequest"]>
    >(async () => {
      throw requestError;
    });
    const signerFromKey = vi.fn<
      NonNullable<PAdESProtocolHandler["signerFromKey"]>
    >(async () => {
      throw signerError;
    });
    const implementation: PAdESProtocolHandler = {
      ...handler(3),
      createCertificateSigningRequest,
      signerFromKey,
    };
    const snapshot = new ProtocolHandlerRegistry([implementation]).require(3);
    const account = Object.create(null) as MajikKey;
    const requestOptions: PAdESCertificateSigningRequestOptions = {
      keyId: KeyId.ED25519,
      subject: { commonName: "Protocol Registry Test" },
    };
    const signerOptions: PAdESHybridSignerOptions = {
      certificates: { ed25519: new Uint8Array([1]), mlDsa65: new Uint8Array([2]) },
    };

    expect(snapshot.createCertificateSigningRequest).toBeTypeOf("function");
    expect(snapshot.signerFromKey).toBeTypeOf("function");
    await expect(
      snapshot.createCertificateSigningRequest!(account, requestOptions),
    ).rejects.toBe(requestError);
    await expect(snapshot.signerFromKey!(account, signerOptions)).rejects.toBe(
      signerError,
    );
    expect(createCertificateSigningRequest).toHaveBeenCalledWith(account, requestOptions);
    expect(signerFromKey).toHaveBeenCalledWith(account, signerOptions);
    expect(Object.isFrozen(snapshot)).toBe(true);
  });
  it("rejects an unknown version", () => {
    expect(() => new ProtocolHandlerRegistry([handler(1)]).require(9)).toThrow(
      /not registered/,
    );
  });
});
