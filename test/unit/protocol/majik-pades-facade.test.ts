import {describe,expect,it,vi} from "vitest";
import {MajikPAdES} from "../../../src/majik-pades.js";
import {ProtocolHandlerRegistry} from "../../../src/protocol/protocol-registry.js";
import {UnsupportedOperationError} from "../../../src/core/errors.js";
import type {PAdESProtocolHandler} from "../../../src/protocol/protocol-handler.js";
import type {PAdESSigner,PAdESSignOptions} from "../../../src/protocol/v1/types.js";

const signer={} as PAdESSigner;
const options={profile:"B-B"} as PAdESSignOptions;

describe("MajikPAdES facade",()=>{
 it("delegates operations through the selected protocol handler",async()=>{
  const custom:PAdESProtocolHandler={
   version:7,
   sign:vi.fn(async (document:Uint8Array)=>({document,profile:"B-B" as const,signatureFieldName:"S1"})),
   verify:vi.fn(async()=>[])
  };
  const facade=new MajikPAdES(7,new ProtocolHandlerRegistry([custom]));
  const bytes=new Uint8Array([7]);
  await facade.sign(bytes,signer,options);
  await facade.verify(bytes);
  expect(custom.sign).toHaveBeenCalledWith(bytes,signer,options);
  expect(custom.verify).toHaveBeenCalledWith(bytes,undefined);
 });
 it("selects V1 by default but does not pretend signing is implemented",async()=>{
  const facade=new MajikPAdES();
  expect(MajikPAdES.currentProtocolVersion).toBe(1);
  await expect(facade.sign(new Uint8Array(),signer,options)).rejects.toBeInstanceOf(UnsupportedOperationError);
  await expect(facade.verify(new Uint8Array())).rejects.toBeInstanceOf(UnsupportedOperationError);
 });
 it("rejects an unsupported protocol selection at construction",()=>{
  expect(()=>new MajikPAdES(22)).toThrow(/not registered/);
 });
});
