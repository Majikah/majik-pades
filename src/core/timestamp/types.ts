/** Explicit RFC 3161 timestamp request options. */
export interface TimestampOptions {
  readonly policyOid?: string;
  readonly nonce?: Uint8Array;
  readonly timeoutMs: number;
}
