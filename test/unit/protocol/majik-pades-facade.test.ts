import { describe, expect, it, vi } from "vitest";
import {
  MajikPAdES,
  PADES_PROTOCOL_REGISTRY,
} from "../../../src/majik-pades.js";
import { ProtocolHandlerRegistry } from "../../../src/protocol/protocol-registry.js";
import type { PAdESProtocolHandler } from "../../../src/protocol/protocol-handler.js";
import type {
  PAdESSigner,
  PAdESSignOptions,
} from "../../../src/protocol/v1/types.js";

const signer = {} as PAdESSigner;
const options = { profile: "B-B" } as PAdESSignOptions;

describe("MajikPAdES facade", () => {
  it("delegates operations through the selected protocol handler", async () => {
    const custom: PAdESProtocolHandler = {
      version: 7,
      sign: vi.fn(async (document: Uint8Array) => ({
        document,
        profile: "B-B" as const,
        signatureFieldName: "S1",
        signatureAlgorithm: { oid: "1.3.101.112" },
        digestAlgorithm: { oid: "2.16.840.1.101.3.4.2.3" },
        revision: 1,
      })),
      verify: vi.fn(async () => []),
    };
    const facade = new MajikPAdES(7, new ProtocolHandlerRegistry([custom]));
    const bytes = new Uint8Array([7]);
    await facade.sign(bytes, signer, options);
    await facade.verify(bytes);
    expect(custom.sign).toHaveBeenCalledWith(bytes, signer, options);
    expect(custom.verify).toHaveBeenCalledWith(bytes, undefined);
  });
  it("selects the implemented V1 B-B protocol by default", () => {
    const facade = new MajikPAdES();
    expect(MajikPAdES.currentProtocolVersion).toBe(1);
    expect(PADES_PROTOCOL_REGISTRY.require(1).version).toBe(1);
    expect(facade).toBeInstanceOf(MajikPAdES);
  });
  it("rejects an unsupported protocol selection at construction", () => {
    expect(() => new MajikPAdES(22)).toThrow(/not registered/);
  });
});
