import {KEY_ALGORITHMS} from "@majikah/majik-key";
import type {SignatureHandlerRegistry,SignatureHandler} from "@majikah/majik-signature";
import {PADES_CRYPTOGRAPHIC_POLICY_EDITION,PADES_STANDARD_EDITION} from "../constants.js";
import type {CertificateProvider} from "../certificate/certificate-provider.js";
import type {KeyProvider,SigningKeyReference} from "./key-provider.js";
import type {AlgorithmIdentifier} from "./algorithm-identifiers.js";
import {AlgorithmIdentifierRegistry,type AlgorithmMapping} from "./algorithm-registry.js";
import type {PAdESProfileId} from "../pades/profiles.js";

/** Exact ETSI/PAdES policy context for one capability resolution. */
export interface AlgorithmPolicy {
 readonly etsiStandard:"ETSI TS 119 312";
 readonly etsiStandardEdition:typeof PADES_CRYPTOGRAPHIC_POLICY_EDITION;
 readonly padesStandard:"ETSI EN 319 142-1";
 readonly padesEdition:typeof PADES_STANDARD_EDITION;
 readonly profile:PAdESProfileId;
 readonly operation:"sign"|"verify";
 readonly allowExperimental?:boolean;
}
/** One derived capability after all metadata, certificate, and policy gates pass. */
export interface SigningCapability {
 readonly keyId:string;
 readonly standard:string;
 readonly lifecycleStatus:"stable"|"experimental";
 readonly supportedOperations:readonly ("sign"|"verify")[];
 readonly signatureAlgorithm:AlgorithmIdentifier;
 readonly subjectPublicKeyInfoAlgorithm:AlgorithmIdentifier;
 readonly digestRequirements:readonly string[];
 readonly permittedProfiles:readonly PAdESProfileId[];
 readonly policyEdition:typeof PADES_CRYPTOGRAPHIC_POLICY_EDITION;
}
/** Per-candidate key and certificate pair to evaluate. */
export interface CapabilityCandidate {readonly keyReference:SigningKeyReference;readonly certificate:Uint8Array;}
type MajikKeyAlgorithmDefinition=(typeof KEY_ALGORITHMS)[keyof typeof KEY_ALGORITHMS];
/** Dependencies are the public Majik registries plus injected key/certificate boundaries. */
export interface CapabilityResolverDependencies {
 readonly keyAlgorithms:Readonly<Record<string,MajikKeyAlgorithmDefinition>>;
 readonly signatureHandlers:Pick<SignatureHandlerRegistry,"get">;
 readonly algorithmIdentifiers:AlgorithmIdentifierRegistry;
 readonly keyProvider:KeyProvider;
 readonly certificateProvider:CertificateProvider;
}
/** Type guard for an accepted algorithm lifecycle state. */
function isEligibleStatus(status:string,allowExperimental:boolean):status is "stable"|"experimental"{
 return status==="stable"||(status==="experimental"&&allowExperimental);
}
/** Validate the pinned policy identifiers; do not silently substitute a newer/different edition. */
function isSupportedPolicy(policy:AlgorithmPolicy):boolean{
 return policy.etsiStandard==="ETSI TS 119 312"&&policy.etsiStandardEdition===PADES_CRYPTOGRAPHIC_POLICY_EDITION&&policy.padesStandard==="ETSI EN 319 142-1"&&policy.padesEdition===PADES_STANDARD_EDITION;
}
/**
 * Build a fail-closed resolver. Candidates missing any registry, handler,
 * standards, certificate/key, key-usage, or profile gate are excluded.
 */
export function createSigningCapabilityResolver(dependencies:CapabilityResolverDependencies):
 (input:{readonly candidates:readonly CapabilityCandidate[];readonly algorithmPolicy:AlgorithmPolicy})=>Promise<readonly SigningCapability[]>{
 const {keyAlgorithms,signatureHandlers,algorithmIdentifiers,keyProvider,certificateProvider}=dependencies;
 return async(input)=>{
  const policy=input.algorithmPolicy;
  if(!isSupportedPolicy(policy))return Object.freeze([]);
  const allowExperimental=policy.allowExperimental===true;
  const seen=new Set<string>();const capabilities:SigningCapability[]=[];
  for(const candidate of input.candidates){
   const keyId=candidate.keyReference.keyId;
   if(seen.has(keyId)||!keyId||candidate.keyReference.id.length===0)continue;
   seen.add(keyId);
   const definition=keyAlgorithms[keyId];
   if(!definition||definition.id!==keyId||definition.purpose!=="signature"||!definition.implemented||!isEligibleStatus(definition.status,allowExperimental))continue;
   const handler:SignatureHandler|undefined=signatureHandlers.get(keyId);
   if(!handler||handler.keyId!==keyId||handler.standard!==definition.standard||handler.status!==definition.status)continue;
   const mapping:AlgorithmMapping|undefined=algorithmIdentifiers.resolveForKey(keyId);
   if(!mapping||mapping.keyId!==keyId||!mapping.digestAlgorithms.length||!mapping.permittedProfiles.includes(policy.profile))continue;
   try{
    const publicKey=await keyProvider.getPublicKey(candidate.keyReference);
    if(!(publicKey instanceof Uint8Array)||publicKey.length===0)continue;
    const metadata=await certificateProvider.inspect(candidate.certificate);
    if(metadata.publicKeyAlgorithm.oid!==mapping.subjectPublicKeyInfoAlgorithm.oid)continue;
    if(!metadata.keyUsage.includes("digitalSignature"))continue;
    if(!await certificateProvider.matchesPublicKey(candidate.certificate,publicKey))continue;
    const supportedOperations=Object.freeze([policy.operation]);
    capabilities.push(Object.freeze({
     keyId,standard:definition.standard,lifecycleStatus:definition.status as "stable"|"experimental",
     supportedOperations,signatureAlgorithm:mapping.signatureAlgorithm,
     subjectPublicKeyInfoAlgorithm:mapping.subjectPublicKeyInfoAlgorithm,
     digestRequirements:Object.freeze([...mapping.digestAlgorithms]),
     permittedProfiles:Object.freeze([...mapping.permittedProfiles]),
     policyEdition:PADES_CRYPTOGRAPHIC_POLICY_EDITION
    }));
   }catch{
    // Malformed/unavailable provider or certificate evidence is indeterminate: never enable.
    continue;
   }
  }
  return Object.freeze(capabilities.sort((a,b)=>a.keyId.localeCompare(b.keyId)));
 };
}
