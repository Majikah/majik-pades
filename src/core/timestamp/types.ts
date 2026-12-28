/** Options for requesting and validating a PAdES signature timestamp. */
export interface TimestampOptions {
  /** Optional TSA policy OID; the returned token must contain the same policy. */
  readonly policyOid?: string;
  /** Optional caller-supplied nonce; otherwise a fresh cryptographic nonce is generated per attempt. */
  readonly nonce?: Uint8Array;
  /** Maximum duration allowed for one TSA transport attempt. */
  readonly timeoutMs: number;
  /** Total transport attempts, from 1 to 3. Each retry gets a fresh nonce. */
  readonly maxAttempts?: number;
}
