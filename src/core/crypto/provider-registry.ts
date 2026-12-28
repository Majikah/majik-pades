import {MajikPAdESError} from "../errors.js";
import type {SignatureProvider} from "./signer-provider.js";
/** Immutable registry of injected signature providers. */
export class SignatureProviderRegistry {
 readonly #providers:ReadonlyMap<string,SignatureProvider>;
 /** @param providers Providers to register; empty and duplicate identifiers are rejected. */
 constructor(providers:readonly SignatureProvider[]){
  const map=new Map<string,SignatureProvider>();
  for(const provider of providers){
   if(!provider.id||provider.id.trim().length===0) throw new MajikPAdESError("ERR_INVALID_ARGUMENT","Signature provider id must be non-empty.");
   if(map.has(provider.id)) throw new MajikPAdESError("ERR_DUPLICATE_PROVIDER","Duplicate signature provider: "+provider.id);
   map.set(provider.id,provider);
  }
  this.#providers=map; Object.freeze(this);
 }
 /** Look up a provider without throwing. */
 get(id:string):SignatureProvider|undefined{return this.#providers.get(id);}
 /** Resolve a provider or throw a typed error. */
 require(id:string):SignatureProvider{
  const p=this.get(id);
  if(!p) throw new MajikPAdESError("ERR_PROVIDER_NOT_FOUND","No signature provider is registered as "+id+".");
  return p;
 }
 /** Return a frozen provider list ordered by stable identifier. */
 list():readonly SignatureProvider[]{return Object.freeze([...this.#providers.values()].sort((a,b)=>a.id.localeCompare(b.id)));}
}
