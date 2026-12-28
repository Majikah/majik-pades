import {MajikPAdESError} from "../errors.js";
import {PADES_PROFILES,type PAdESProfileDescriptor,type PAdESProfileId} from "./profiles.js";
/** Immutable lookup view over the canonical built-in PAdES profile descriptors. */
export class PAdESProfileRegistry {
 readonly #profiles:ReadonlyMap<string,PAdESProfileDescriptor>;
 /** Construct the registry from the canonical descriptor tuple only. */
 constructor(){
  const map=new Map<string,PAdESProfileDescriptor>();
  for(const profile of PADES_PROFILES)map.set(profile.id,profile);
  this.#profiles=map;Object.freeze(this);
 }
 /** Look up one of the four canonical profiles without throwing. */
 get(id:string):PAdESProfileDescriptor|undefined{return this.#profiles.get(id);}
 /** Resolve a canonical profile or throw when it is unknown. */
 require(id:string):PAdESProfileDescriptor{
  const profile=this.get(id);
  if(!profile)throw new MajikPAdESError("ERR_PROFILE_NOT_FOUND","Unknown PAdES profile: "+id);
  return profile;
 }
 /** Return a new frozen snapshot in canonical baseline order. */
 list():readonly PAdESProfileDescriptor[]{return Object.freeze([...this.#profiles.values()]);}
}
/** Shared immutable registry used by root and profiles subpath exports. */
export const PADES_PROFILE_REGISTRY=new PAdESProfileRegistry();
/** Look up a canonical PAdES baseline profile. */
export function getPAdESProfile(id:string):PAdESProfileDescriptor|undefined{return PADES_PROFILE_REGISTRY.get(id);}
/** Resolve a canonical PAdES baseline profile or throw when it is unknown. */
export function requirePAdESProfile(id:string):PAdESProfileDescriptor{return PADES_PROFILE_REGISTRY.require(id);}
/** List the canonical immutable PAdES baseline profiles. */
export function listPAdESProfiles():readonly PAdESProfileDescriptor[]{return PADES_PROFILE_REGISTRY.list();}
/** Type guard for the four built-in profile identifiers. */
export function isPAdESProfileId(value:string):value is PAdESProfileId{return PADES_PROFILE_REGISTRY.get(value)!==undefined;}
