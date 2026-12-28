import { describe, expect, it, vi } from "vitest";
import type { MajikKey } from "@majikah/majik-key";
import type { FileLike } from "@majikah/majik-signature";
import {
  MajikPAdES,
  PADES_PROTOCOL_REGISTRY,
} from "../../../src/majik-pades.js";
import { ProtocolHandlerRegistry } from "../../../src/protocol/protocol-registry.js";
import type { PAdESProtocolHandler } from "../../../src/protocol/protocol-handler.js";
import type { PAdESSignOptions } from "../../../src/protocol/v1/types.js";

const account = Object.create(null) as MajikKey;
const bytes = new Uint8Array([7]);
const file: FileLike = bytes;
const options: PAdESSignOptions = {
  profile: "B-B",
  certificate: new Uint8Array([0x30]),
  field: {
    name: "Signature-1",
    page: 0,
    rect: [0, 0, 100, 40],
  },
};

describe("MajikPAdES facade", () => {
  it("delegates FileLike, MajikKey, and options through the selected protocol handler", async () => {
    const custom: PAdESProtocolHandler = {
      version: 7,
      sign: vi.fn<PAdESProtocolHandler["sign"]>(async () => ({
        document: bytes,
        profile: "B-B",
        signatureFieldName: "S1",
        signatureAlgorithm: { oid: "1.3.101.112" },
        digestAlgorithm: { oid: "2.16.840.1.101.3.4.2.3" },
        revision: 1,
      })),
      verify: vi.fn<PAdESProtocolHandler["verify"]>(async () => []),
    };
    const facade = new MajikPAdES(7, new ProtocolHandlerRegistry([custom]));
    await facade.sign(file, account, options);
    await facade.verify(file);
    expect(custom.sign).toHaveBeenCalledWith(file, account, options);
    expect(custom.verify).toHaveBeenCalledWith(file, undefined);
  });

  it("exposes static sign, verify, and hybrid entry points", () => {
    expect(MajikPAdES.sign).toBeTypeOf("function");
    expect(MajikPAdES.verify).toBeTypeOf("function");
    expect(MajikPAdES.signHybrid).toBeTypeOf("function");
    expect(MajikPAdES.createCertificateSigningRequest).toBeTypeOf("function");
    expect(MajikPAdES.signerFromKey).toBeTypeOf("function");
    expect(MajikPAdES.verifyHybrid).toBeTypeOf("function");
  });

  it("selects the implemented V1 protocol by default", () => {
    const facade = new MajikPAdES();
    expect(MajikPAdES.currentProtocolVersion).toBe(1);
    expect(PADES_PROTOCOL_REGISTRY.require(1).version).toBe(1);
    expect(facade).toBeInstanceOf(MajikPAdES);
  });

  it("rejects an unsupported protocol selection at construction", () => {
    expect(() => new MajikPAdES(22)).toThrow(/not registered/);
  });
});
