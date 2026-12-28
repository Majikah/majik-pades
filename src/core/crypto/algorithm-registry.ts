import {KeyId} from "@majikah/majik-key";
import {MajikPAdESError} from "../errors.js";
import type {PAdESProfileId} from "../pades/profiles.js";
import {algorithmIdentifierMatches,copyAlgorithmIdentifier,isValidObjectIdentifier,type AlgorithmIdentifier} from "./algorithm-identifiers.js";
/** Standards mapping for one Majik Key identifier; it is not a supported-key list. */
export interface AlgorithmMapping {
 readonly keyId:string;readonly signatureAlgorithm:AlgorithmIdentifier;
 readonly subjectPublicKeyInfoAlgorithm:AlgorithmIdentifier;
 readonly digestAlgorithms:readonly string[];readonly permittedProfiles:readonly PAdESProfileId[];
}
function copyMapping(value:AlgorithmMapping):AlgorithmMapping{
 return Object.freeze({keyId:value.keyId,signatureAlgorithm:copyAlgorithmIdentifier(value.signatureAlgorithm),
  subjectPublicKeyInfoAlgorithm:copyAlgorithmIdentifier(value.subjectPublicKeyInfoAlgorithm),
  digestAlgorithms:Object.freeze([...value.digestAlgorithms]),permittedProfiles:Object.freeze([...value.permittedProfiles])});
}
const BASELINE_PROFILES:readonly PAdESProfileId[]=Object.freeze(["B-B","B-T","B-LT","B-LTA"]);
const SHA256="2.16.840.1.101.3.4.2.1";
/**
 * Initial RFC 8410/RFC 9881 OID mappings. Eligibility still depends on the
 * Majik Key and Signature registries, certificate matching, and pinned ETSI policy.
 */
export const MAJIK_ALGORITHM_MAPPINGS:readonly AlgorithmMapping[]=Object.freeze([
 copyMapping({keyId:KeyId.ED25519,signatureAlgorithm:{oid:"1.3.101.112"},subjectPublicKeyInfoAlgorithm:{oid:"1.3.101.112"},digestAlgorithms:[SHA256],permittedProfiles:BASELINE_PROFILES}),
 copyMapping({keyId:KeyId.ML_DSA_44,signatureAlgorithm:{oid:"2.16.840.1.101.3.4.3.17"},subjectPublicKeyInfoAlgorithm:{oid:"2.16.840.1.101.3.4.3.17"},digestAlgorithms:[SHA256],permittedProfiles:BASELINE_PROFILES}),
 copyMapping({keyId:KeyId.ML_DSA_65,signatureAlgorithm:{oid:"2.16.840.1.101.3.4.3.18"},subjectPublicKeyInfoAlgorithm:{oid:"2.16.840.1.101.3.4.3.18"},digestAlgorithms:[SHA256],permittedProfiles:BASELINE_PROFILES}),
 copyMapping({keyId:KeyId.ML_DSA_87,signatureAlgorithm:{oid:"2.16.840.1.101.3.4.3.19"},subjectPublicKeyInfoAlgorithm:{oid:"2.16.840.1.101.3.4.3.19"},digestAlgorithms:[SHA256],permittedProfiles:BASELINE_PROFILES})
]);
/** Immutable lookup over CMS/X.509 mappings without duplicating Majik Key metadata. */
export class AlgorithmIdentifierRegistry {
 readonly #byKey:ReadonlyMap<string,AlgorithmMapping>;readonly #byOid:ReadonlyMap<string,AlgorithmMapping>;
 /** @param mappings Standards mapping records; duplicate keys and conflicting OIDs are rejected. */
 constructor(mappings:readonly AlgorithmMapping[]=MAJIK_ALGORITHM_MAPPINGS){
  const byKey=new Map<string,AlgorithmMapping>();const byOid=new Map<string,AlgorithmMapping>();
  for(const raw of mappings){
   if(!raw.keyId||byKey.has(raw.keyId))throw new MajikPAdESError("ERR_INVALID_ARGUMENT","Missing or duplicate algorithm mapping for "+raw.keyId);
   const mapping=copyMapping(raw);
   if(!mapping.digestAlgorithms.length||!mapping.permittedProfiles.length||mapping.digestAlgorithms.some(oid=>!isValidObjectIdentifier(oid)))throw new MajikPAdESError("ERR_INVALID_ARGUMENT","Algorithm mappings require valid digest OIDs and profile policy metadata.");
   byKey.set(mapping.keyId,mapping);
   for(const oid of [mapping.signatureAlgorithm.oid,mapping.subjectPublicKeyInfoAlgorithm.oid]){
    const existing=byOid.get(oid);
    if(existing&&existing.keyId!==mapping.keyId)throw new MajikPAdESError("ERR_INVALID_ARGUMENT","Ambiguous algorithm OID mapping: "+oid);
    byOid.set(oid,mapping);
   }
  }
  this.#byKey=byKey;this.#byOid=byOid;Object.freeze(this);
 }
 /** Resolve a mapping by Majik Key identifier. */
 resolveForKey(keyId:string):AlgorithmMapping|undefined{const value=this.#byKey.get(keyId);return value?copyMapping(value):undefined;}
 /** Resolve a mapping by recognized signature or SubjectPublicKeyInfo OID. */
 resolveByOid(oid:string):AlgorithmMapping|undefined{if(!isValidObjectIdentifier(oid))return undefined;const value=this.#byOid.get(oid);return value?copyMapping(value):undefined;}
 /**
  * Resolve an identifier only when both OID and parameters exactly match
  * the registered form. For Ed25519/ML-DSA, parameters must be absent.
  */
 resolveIdentifier(identifier:AlgorithmIdentifier,kind:"signature"|"subjectPublicKeyInfo"="signature"):AlgorithmMapping|undefined{
  if(!identifier||!isValidObjectIdentifier(identifier.oid))return undefined;
  const mapping=this.#byOid.get(identifier.oid);if(!mapping)return undefined;
  const expected=kind==="signature"?mapping.signatureAlgorithm:mapping.subjectPublicKeyInfoAlgorithm;
  return algorithmIdentifierMatches(identifier,expected)?copyMapping(mapping):undefined;
 }
 /** Return a frozen snapshot of the standards mappings. */
 list():readonly AlgorithmMapping[]{return Object.freeze([...this.#byKey.values()].map(copyMapping));}
}
/** Default immutable CMS/X.509 mapping registry. */
export const ALGORITHM_IDENTIFIER_REGISTRY=new AlgorithmIdentifierRegistry();
