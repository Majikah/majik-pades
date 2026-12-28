import type { Asn1Limits, Asn1Value } from "./types.js";
/** Runtime-neutral DER encoder and bounded DER/BER decoder contract. */
export interface Asn1Codec {
  /** Encode a value using canonical DER. */ encodeDer(
    value: Asn1Value,
  ): Uint8Array;
  /** Decode strict DER while enforcing all resource limits. */ decodeDer(
    bytes: Uint8Array,
    limits: Asn1Limits,
  ): Asn1Value;
  /** Decode supported BER forms while enforcing all resource limits. */ decodeBer(
    bytes: Uint8Array,
    limits: Asn1Limits,
  ): Asn1Value;
}
