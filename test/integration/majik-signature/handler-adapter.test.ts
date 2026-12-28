import {describe,expect,it,vi} from "vitest";
import {KEY_ALGORITHMS,KeyId} from "@majikah/majik-key";
import type {SignatureHandler,SignatureHandlerRegistry} from "@majikah/majik-signature";
import {MajikSignatureAdapter} from "../../../src/adapters/majik-signature/signer-provider.js";
import {ALGORITHM_IDENTIFIER_REGISTRY} from "../../../src/core/crypto/algorithm-registry.js";
import type {KeyProvider,SigningKeyReference} from "../../../src/core/crypto/key-provider.js";
describe("MajikSignatureAdapter",()=>{
 it("passes exact CMS input bytes to the public low-level handler",async()=>{
  const definition=KEY_ALGORITHMS[KeyId.ED25519]!;
  const sign=vi.fn(async(input:{message:Uint8Array;privateKey:Uint8Array})=>new Uint8Array([7]));
  const verify=vi.fn(async()=>true);
  const handler={keyId:KeyId.ED25519,name:"Ed25519",standard:definition.standard,status:definition.status,sizes:{publicKey:32,privateKey:64,signature:64},sign,verify} as unknown as SignatureHandler;
  const registry={get:(id:string)=>id===KeyId.ED25519?handler:undefined,list:()=>[handler]} as unknown as SignatureHandlerRegistry;
  const keyProvider:KeyProvider={
   getPublicKey:vi.fn(async()=>new Uint8Array([1])),
   withPrivateKey:async <T>(_reference:SigningKeyReference,use:(privateKey:Uint8Array)=>Promise<T>):Promise<T>=>use(new Uint8Array([2,3]))
  };
  const adapter=new MajikSignatureAdapter(keyProvider,ALGORITHM_IDENTIFIER_REGISTRY,registry);
  const provider=adapter.require(KeyId.ED25519);
  const message=new Uint8Array([0x31,0x82,0x01]);
  const ref={id:"account",keyId:KeyId.ED25519};
  expect(await provider.sign(message,ref)).toEqual(new Uint8Array([7]));
  expect(sign).toHaveBeenCalledOnce();
  expect(sign.mock.calls[0]?.[0].message).toBe(message);
  expect(await provider.verify(message,new Uint8Array([7]),new Uint8Array([1]))).toBe(true);
  expect(verify).toHaveBeenCalledOnce();
 });
 it("rejects a key reference for a different algorithm",async()=>{
  const definition=KEY_ALGORITHMS[KeyId.ED25519]!;
  const handler={keyId:KeyId.ED25519,name:"Ed25519",standard:definition.standard,status:definition.status,sizes:{publicKey:32,privateKey:64,signature:64},sign:vi.fn(async()=>new Uint8Array()),verify:vi.fn(async()=>true)} as unknown as SignatureHandler;
  const registry={get:()=>handler,list:()=>[handler]} as unknown as SignatureHandlerRegistry;
  const keys={getPublicKey:vi.fn(async()=>new Uint8Array()),withPrivateKey:vi.fn(async()=>new Uint8Array())} as unknown as KeyProvider;
  const provider=new MajikSignatureAdapter(keys,ALGORITHM_IDENTIFIER_REGISTRY,registry).require(KeyId.ED25519);
  await expect(provider.sign(new Uint8Array(),{id:"a",keyId:KeyId.ML_DSA_87})).rejects.toThrow(/does not match/);
 });
});
