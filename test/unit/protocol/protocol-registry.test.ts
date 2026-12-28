import { describe, expect, it, vi } from "vitest";
import { ProtocolHandlerRegistry } from "../../../src/protocol/protocol-registry.js";
import type { PAdESProtocolHandler } from "../../../src/protocol/protocol-handler.js";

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
  it("rejects an unknown version", () => {
    expect(() => new ProtocolHandlerRegistry([handler(1)]).require(9)).toThrow(
      /not registered/,
    );
  });
});
