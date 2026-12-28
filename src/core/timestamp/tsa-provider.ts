/** Options passed to a TSA transport; the request and response are complete DER protocol values. */
export interface TsaTransportOptions {
  readonly timeoutMs: number;
  readonly signal: AbortSignal;
}

/**
 * Trusted Timestamp Authority transport boundary.
 *
 * The caller constructs and validates RFC 3161 structures. Implementations
 * perform only the transport: DER TimeStampReq in, DER TimeStampResp out.
 */
export interface TsaProvider {
  timestamp(
    requestDer: Uint8Array,
    options: TsaTransportOptions,
  ): Promise<Uint8Array>;
}
