import {describe,expect,it,vi} from "vitest";
import {MajikKey,KeyId} from "@majikah/majik-key";
import {MajikKeyAdapter} from "../../../src/adapters/majik-key/key-provider.js";
describe("MajikKeyAdapter",()=>{
 it("copies private bytes for callback use and wipes only its temporary copy",async()=>{
  const secret=new Uint8Array([8,9,10]);
  const account={fingerprint:"account-fingerprint",isLocked:false,getPublicKey:vi.fn(()=>new Uint8Array([1,2])),getPrivateKey:vi.fn(()=>secret)} as unknown as MajikKey;
  const adapter=new MajikKeyAdapter(account);
  const ref=adapter.reference(KeyId.ED25519);
  let callbackBytes:Uint8Array|undefined;
  const value=await adapter.withPrivateKey(ref,async bytes=>{callbackBytes=bytes;expect(bytes).not.toBe(secret);expect(bytes).toEqual(secret);return "ok";});
  expect(value).toBe("ok");
  expect(callbackBytes).toEqual(new Uint8Array([0,0,0]));
  expect(secret).toEqual(new Uint8Array([8,9,10]));
 });
 it("wipes temporary bytes when the callback rejects",async()=>{
  const account={fingerprint:"account-fingerprint",isLocked:false,getPublicKey:()=>new Uint8Array([1]),getPrivateKey:()=>new Uint8Array([3,4])} as unknown as MajikKey;
  const adapter=new MajikKeyAdapter(account);let temporary:Uint8Array|undefined;
  await expect(adapter.withPrivateKey(adapter.reference(KeyId.ED25519),async bytes=>{temporary=bytes;throw new Error("operation failed");})).rejects.toThrow("operation failed");
  expect(temporary).toEqual(new Uint8Array([0,0]));
 });
 it("rejects a locked account and references from another account",async()=>{
  const account={fingerprint:"account-fingerprint",isLocked:true,getPublicKey:()=>new Uint8Array([1]),getPrivateKey:()=>new Uint8Array([3])} as unknown as MajikKey;
  const adapter=new MajikKeyAdapter(account);const ref=adapter.reference(KeyId.ED25519);
  await expect(adapter.withPrivateKey(ref,async()=>0)).rejects.toThrow(/locked/);
  await expect(adapter.getPublicKey({id:"other",keyId:KeyId.ED25519})).rejects.toThrow(/different/);
 });
});
