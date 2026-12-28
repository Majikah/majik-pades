/** ASN.1 AlgorithmIdentifier represented at the CMS/X.509 boundary. */
export interface AlgorithmIdentifier {
  /** Dotted-decimal object identifier. */
  readonly oid: string;
  /** DER-encoded parameters when the governing specification defines them. */
  readonly parameters?: Uint8Array;
}
/** Clone an identifier without sharing mutable parameter bytes. */
export function copyAlgorithmIdentifier(value: AlgorithmIdentifier): AlgorithmIdentifier {
  return Object.freeze({ oid:value.oid, ...(value.parameters ? {parameters:Uint8Array.from(value.parameters)} : {}) });
}
