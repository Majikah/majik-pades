import { PADES_STANDARD_EDITION } from "../../core/constants.js";
import { UnsupportedOperationError } from "../../core/errors.js";
import type { PAdESProtocolHandler } from "../protocol-handler.js";
import { MAJIK_PADES_V1 } from "./constants.js";
import type {
  PAdESSigner,
  PAdESSignOptions,
  PAdESSignResult,
  PAdESVerifyOptions,
  PAdESVerificationReport,
} from "./types.js";
/** V1 protocol contract; PDF signing and verification deliberately fail closed in Stage 1. */
export class MajikPAdESV1 implements PAdESProtocolHandler {
  readonly version = MAJIK_PADES_V1;
  readonly profileEdition = PADES_STANDARD_EDITION;
  constructor() {
    Object.freeze(this);
  }
  /** @throws UnsupportedOperationError PDF/CMS signing is not implemented in Stage 1. */
  async sign(
    _document: Uint8Array,
    _signer: PAdESSigner,
    _options: PAdESSignOptions,
  ): Promise<PAdESSignResult> {
    throw new UnsupportedOperationError("PAdES V1 signing");
  }
  /** @throws UnsupportedOperationError PDF parsing and PAdES verification are not implemented in Stage 1. */
  async verify(
    _document: Uint8Array,
    _options?: PAdESVerifyOptions,
  ): Promise<readonly PAdESVerificationReport[]> {
    throw new UnsupportedOperationError("PAdES V1 verification");
  }
}
