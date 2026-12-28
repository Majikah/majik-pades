/** Stable error codes exposed by the MajikPAdES package. */
export type MajikPAdESErrorCode =
  | "ERR_INVALID_ARGUMENT"
  | "ERR_PROTOCOL_NOT_FOUND"
  | "ERR_DUPLICATE_PROTOCOL"
  | "ERR_DUPLICATE_PROVIDER"
  | "ERR_PROVIDER_NOT_FOUND"
  | "ERR_UNSUPPORTED_OPERATION"
  | "ERR_PROFILE_NOT_FOUND"
  | "ERR_ALGORITHM_NOT_PERMITTED";

/** Base error carrying a stable machine-readable code. */
export class MajikPAdESError extends Error {
  /** @param code Stable error code. @param message Human-readable diagnostic. @param options Standard Error options. */
  constructor(
    readonly code: MajikPAdESErrorCode,
    message: string,
    options?: ErrorOptions,
  ) {
    super(message, options);
    this.name = "MajikPAdESError";
  }
}

/** Raised when a selected protocol version is not registered. */
export class ProtocolNotFoundError extends MajikPAdESError {
  /** @param version Requested protocol version. */
  constructor(version: number) {
    super(
      "ERR_PROTOCOL_NOT_FOUND",
      "PAdES protocol version " + version + " is not registered.",
    );
    this.name = "ProtocolNotFoundError";
  }
}

/** Raised when a protocol contract exists but its operation is not implemented. */
export class UnsupportedOperationError extends MajikPAdESError {
  /** @param operation Name of the unavailable operation. */
  constructor(operation: string) {
    super(
      "ERR_UNSUPPORTED_OPERATION",
      operation + " is not implemented by this MajikPAdES protocol version.",
    );
    this.name = "UnsupportedOperationError";
  }
}
