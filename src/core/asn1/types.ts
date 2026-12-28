/** Runtime-neutral ASN.1 value model. */
export interface Asn1Value {
  readonly tagClass: 0 | 1 | 2 | 3;
  readonly tagNumber: number;
  readonly constructed: boolean;
  readonly value: Uint8Array | readonly Asn1Value[];
}
/** Explicit memory and recursion limits for untrusted ASN.1 input. */
export interface Asn1Limits {
  readonly maxBytes: number;
  readonly maxDepth: number;
  readonly maxNodes: number;
  readonly maxValueLength: number;
}
