/** Stable ETSI EN 319 142-1 baseline profile identifiers. */
export type PAdESProfileId="B-B"|"B-T"|"B-LT"|"B-LTA";
/** Immutable document-conformance descriptor; it is not a cryptographic preset. */
export interface PAdESProfileDescriptor {
 readonly id:PAdESProfileId; readonly name:string;
 readonly standard:"ETSI EN 319 142-1"; readonly standardEdition:"V1.3.1 (2026-11)";
 readonly level:PAdESProfileId; readonly extends:PAdESProfileId|null;
 readonly requirementSetId:string;
}
function descriptor(id:PAdESProfileId,name:string,predecessor:PAdESProfileId|null):PAdESProfileDescriptor{
 return Object.freeze({id,name,standard:"ETSI EN 319 142-1",standardEdition:"V1.3.1 (2026-11)",level:id,extends:predecessor,requirementSetId:"etsi-en-319-142-1-v1.3.1:"+id.toLowerCase()});
}
/** Canonical immutable set of the four ETSI PAdES baseline profiles. */
export const PADES_PROFILES=Object.freeze([
 descriptor("B-B","PAdES Baseline B-B",null),
 descriptor("B-T","PAdES Baseline B-T","B-B"),
 descriptor("B-LT","PAdES Baseline B-LT","B-T"),
 descriptor("B-LTA","PAdES Baseline B-LTA","B-LT")
] as const);
/** Canonical profile type indexed by the stable profile identifier. */
export type PAdESProfile=(typeof PADES_PROFILES)[number];
