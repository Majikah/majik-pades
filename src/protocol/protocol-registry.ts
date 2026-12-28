import {MajikPAdESError,ProtocolNotFoundError} from "../core/errors.js";
import type {PAdESProtocolHandler} from "./protocol-handler.js";
/** Immutable registry of protocol handlers. */
export class ProtocolHandlerRegistry {
 readonly #handlers:ReadonlyMap<number,PAdESProtocolHandler>;
 /** @param handlers Non-empty collection of unique positive protocol versions. */
 constructor(handlers:readonly PAdESProtocolHandler[]){
  if(handlers.length===0) throw new MajikPAdESError("ERR_INVALID_ARGUMENT","At least one protocol handler is required.");
  const map=new Map<number,PAdESProtocolHandler>();
  for(const handler of handlers){
   if(!Number.isSafeInteger(handler.version)||handler.version<1) throw new MajikPAdESError("ERR_INVALID_ARGUMENT","Protocol versions must be positive safe integers.");
   if(map.has(handler.version)) throw new MajikPAdESError("ERR_DUPLICATE_PROTOCOL","Duplicate PAdES protocol version: "+handler.version);
   map.set(handler.version,handler);
  }
  this.#handlers=map;Object.freeze(this);
 }
 /** Look up a handler without throwing. */
 get(version:number):PAdESProtocolHandler|undefined{return this.#handlers.get(version);}
 /** Resolve a handler or throw a typed error. */
 require(version:number):PAdESProtocolHandler{const h=this.get(version);if(!h)throw new ProtocolNotFoundError(version);return h;}
 /** Return a frozen handler snapshot ordered by protocol version. */
 list():readonly PAdESProtocolHandler[]{return Object.freeze([...this.#handlers.values()].sort((a,b)=>a.version-b.version));}
}
