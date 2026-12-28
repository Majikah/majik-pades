import { describe, expect, it, vi } from "vitest";
import { SignatureProviderRegistry } from "../../../src/core/crypto/provider-registry.js";
import type { SignatureProvider } from "../../../src/core/crypto/signer-provider.js";
function provider(
  id: string,
  parameters = new Uint8Array([1]),
): SignatureProvider {
  return {
    id,
    algorithm: { oid: "1.2.3.4", parameters },
    sign: vi.fn(async () => new Uint8Array([1])),
    verify: vi.fn(async () => true),
  };
}
describe("SignatureProviderRegistry", () => {
  it("rejects duplicate provider identifiers", () => {
    expect(
      () => new SignatureProviderRegistry([provider("p"), provider("p")]),
    ).toThrow(/Duplicate/);
  });
  it("snapshots provider metadata and exposes immutable list views", () => {
    const parameters = new Uint8Array([1]);
    const original = provider("p", parameters);
    const registry = new SignatureProviderRegistry([original]);
    parameters[0] = 9;
    expect(registry.require("p").algorithm.parameters).toEqual(
      new Uint8Array([1]),
    );
    registry.require("p").algorithm.parameters?.fill(8);
    expect(registry.require("p").algorithm.parameters).toEqual(
      new Uint8Array([1]),
    );
    expect(Object.isFrozen(registry.list())).toBe(true);
  });
  it("throws a typed missing-provider error", () => {
    expect(() => new SignatureProviderRegistry([]).require("missing")).toThrow(
      /No signature provider/,
    );
  });
});
