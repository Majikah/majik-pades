import {MajikPAdESError} from "../errors.js";
import {PADES_PROFILES,type PAdESProfileDescriptor,type PAdESProfileId} from "./profiles.js";
/** Immutable lookup view over the single canonical PAdES profile descriptor set. */
export class PAdESProfileRegistry {
 readonly #profiles:ReadonlyMap<string,PAdESProfileDescriptor>;
 /** @param profiles Canonical descriptors; duplicate identifiers are rejected. */
 constructor(profiles:readonly PAdESProfileDescriptor[]=PADES_PROFILES){
  if(profiles.length===0) throw new MajikPAdESError("ERR_INVALID_ARGUMENT","At least one PAdES profile is required.");
  const map=new Map<string,PAdESProfileDescriptor>();
  for(const profile of profiles){
   if(map.has(profile.id)) throw new MajikPAdESError("ERR_INVALID_ARGUMENT","Duplicate PAdES profile: "+profile.id);
   map.set(profile.id,Object.freeze({...profile}));
  }
  this.#profiles=map; Object.freeze(this);
 }
 /** Look up a profile without throwing for unknown identifiers. */
 get(id:string):PAdESProfileDescriptor|undefined{return this.#profiles.get(id);}
 /** Resolve a required profile or throw a typed error. */
 require(id:string):PAdESProfileDescriptor{
  const profile=this.get(id);
  if(!profile) throw new MajikPAdESError("ERR_PROFILE_NOT_FOUND","Unknown PAdES profile: "+id);
  return profile;
 }
 /** Return a new frozen snapshot in canonical baseline order. */
 list():readonly PAdESProfileDescriptor[]{return Object.freeze([...this.#profiles.values()]);}
}
/** Shared immutable registry used by the root and profiles subpath. */
export const PADES_PROFILE_REGISTRY=new PAdESProfileRegistry();
/** Look up a canonical PAdES baseline profile. */
export function getPAdESProfile(id:string):PAdESProfileDescriptor|undefined{return PADES_PROFILE_REGISTRY.get(id);}
/** Resolve a canonical PAdES baseline profile or throw when it is unknown. */
export function requirePAdESProfile(id:string):PAdESProfileDescriptor{return PADES_PROFILE_REGISTRY.require(id);}
/** List the immutable canonical PAdES baseline profiles. */
export function listPAdESProfiles():readonly PAdESProfileDescriptor[]{return PADES_PROFILE_REGISTRY.list();}
/** Type guard for the four built-in profile identifiers. */
export function isPAdESProfileId(value:string):value is PAdESProfileId{return PADES_PROFILE_REGISTRY.get(value)!==undefined;}
