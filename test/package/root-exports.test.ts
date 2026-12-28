import {describe,expect,it} from "vitest";
import * as api from "../../src/index.js";
describe("public root exports",()=>{
 it("exports facade, versioned handler, providers, profiles, capability resolver and utilities",()=>{
  expect(api.MajikPAdES).toBeTypeOf("function");
  expect(api.MajikPAdESV1).toBeTypeOf("function");
  expect(api.SignatureProviderRegistry).toBeTypeOf("function");
  expect(api.PADES_PROFILES).toHaveLength(4);
  expect(api.createSigningCapabilityResolver).toBeTypeOf("function");
  expect(api.concatBytes([new Uint8Array([1]),new Uint8Array([2])])).toEqual(new Uint8Array([1,2]));
 });
});
