import { describe, expect, it } from "vitest";
import * as api from "../../src/index.js";

describe("public root exports", () => {
  it("exports the facade, protocol, provider policy and canonical utility API", () => {
    expect(api.MajikPAdES).toBeTypeOf("function");
    expect(api.MajikPAdES.sign).toBeTypeOf("function");
    expect(api.MajikPAdES.signHybrid).toBeTypeOf("function");
    expect(api.MajikPAdES.createCertificateSigningRequest).toBeTypeOf("function");
    expect(api.MajikPAdES.signerFromKey).toBeTypeOf("function");
    expect(api.createMajikPAdESAdapters).toBeTypeOf("function");
    expect(api.createMajikPAdESSignatureAdapter).toBeTypeOf("function");
    expect(api.MajikX509CertificateProvider).toBeTypeOf("function");
    expect(api.MajikX509TrustProvider).toBeTypeOf("function");
    expect(api.createPAdESCertificateSigningRequest).toBeTypeOf("function");
    expect(api.createPAdESHybridSigner).toBeTypeOf("function");
    expect(api.MajikPAdESV1).toBeTypeOf("function");
    expect(api.SignatureProviderRegistry).toBeTypeOf("function");
    expect(api.PADES_PROFILES).toHaveLength(4);
    expect(api.createSigningCapabilityResolver).toBeTypeOf("function");
    expect(api.normalizeToBytes).toBeTypeOf("function");
    expect(api.createPAdESSignOptions).toBeTypeOf("function");
    expect(api.planPAdESUpgrade).toBeTypeOf("function");
    expect(api.concatBytes([new Uint8Array([1]), new Uint8Array([2])])).toEqual(
      new Uint8Array([1, 2]),
    );
  });
});
