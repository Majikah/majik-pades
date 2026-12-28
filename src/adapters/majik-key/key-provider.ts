import {KEY_ALGORITHMS,KeyId,MajikKey} from "@majikah/majik-key";
import type {KeyProvider,SigningKeyReference} from "../../core/crypto/key-provider.js";

/**
 * Adapt one unlocked/lockable MajikKey account to the PAdES key boundary.
 * Majik Key's public getPrivateKey() API returns a live account-owned buffer;
 * this adapter copies it for the callback and wipes only that temporary copy.
 */
export class MajikKeyAdapter implements KeyProvider {
 readonly #account:MajikKey;
 /** @param account Majik Key account owning the signing keys. */
 constructor(account:MajikKey){this.#account=account;Object.freeze(this);}
 /** Create an opaque reference bound to this account and a public KeyId. */
 reference(keyId:string):SigningKeyReference{
  const definition=KEY_ALGORITHMS[keyId as KeyId];
  if(!definition||definition.purpose!=="signature")throw new TypeError("Not a registered signature KeyId: "+keyId);
  return Object.freeze({id:this.#account.fingerprint,keyId});
 }
 #assertReference(reference:SigningKeyReference):KeyId{
  if(reference.id!==this.#account.fingerprint)throw new TypeError("Signing key reference belongs to a different Majik Key account.");
  const definition=KEY_ALGORITHMS[reference.keyId as KeyId];
  if(!definition||definition.purpose!=="signature"||!definition.implemented)throw new TypeError("Key is not an implemented signature key: "+reference.keyId);
  return reference.keyId as KeyId;
 }
 /** Return a detached public-key copy. */
 async getPublicKey(reference:SigningKeyReference):Promise<Uint8Array>{
  const keyId=this.#assertReference(reference);
  return Uint8Array.from(this.#account.getPublicKey(keyId));
 }
 /**
  * Run an operation against a temporary private-key copy and zeroize that copy.
  * The caller-owned Majik Key store remains responsible for its live account buffer.
  */
 async withPrivateKey<T>(reference:SigningKeyReference,use:(privateKey:Uint8Array)=>Promise<T>):Promise<T>{
  const keyId=this.#assertReference(reference);
  if(this.#account.isLocked)throw new Error("MajikKey is locked. Unlock it before signing.");
  const accountBuffer=this.#account.getPrivateKey(keyId);
  const temporary=Uint8Array.from(accountBuffer);
  try{return await use(temporary);}finally{temporary.fill(0);}
 }
}
