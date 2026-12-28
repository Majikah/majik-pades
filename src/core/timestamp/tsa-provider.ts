import type { TimestampOptions } from "./types.js";
/** Trusted Timestamp Authority boundary; implementations own network transport. */
export interface TsaProvider {
  timestamp(
    messageImprint: Uint8Array,
    options: TimestampOptions,
  ): Promise<Uint8Array>;
}
