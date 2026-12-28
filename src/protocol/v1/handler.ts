import { createLibPdfBackend } from "../../adapters/libpdf-core/pdf-backend.js";
import { NodeX509CertificateProvider } from "../../core/certificate/x509-provider.js";
import type { CertificateProvider } from "../../core/certificate/certificate-provider.js";
import type { PdfBackend } from "../../core/pdf/pdf-backend.js";
import { PAdESBaselineService } from "../../core/pades/baseline-bb-service.js";
import type { PAdESProtocolHandler } from "../protocol-handler.js";
import { PADES_STANDARD_EDITION } from "../../core/constants.js";
import { MAJIK_PADES_V1 } from "./constants.js";
import type {
  PAdESSigner,
  PAdESSignOptions,
  PAdESSignResult,
  PAdESVerifyOptions,
  PAdESVerificationReport,
} from "./types.js";

/** Dependencies for deterministic V1 protocol tests and embedded deployments. */
export interface MajikPAdESV1Dependencies {
  /** Optional injected PDF backend; defaults to the pinned LibPDF adapter. */
  readonly pdfBackend?: PdfBackend;
  /** Optional injected X.509 parser; defaults to Node's strict DER-backed provider. */
  readonly certificateProvider?: CertificateProvider;
  /** Optional clock for signer certificate validity checks. */
  readonly now?: () => Date;
}

/** PAdES V1 protocol handler implementing Baseline B-B and B-T signing and verification. */
export class MajikPAdESV1 implements PAdESProtocolHandler {
  readonly version = MAJIK_PADES_V1;
  readonly profileEdition = PADES_STANDARD_EDITION;
  readonly #dependencies: MajikPAdESV1Dependencies;
  #servicePromise: Promise<PAdESBaselineService> | undefined;

  /**
   * @param dependencies PDF, X.509 and clock boundaries for this protocol instance.
   */
  constructor(dependencies: MajikPAdESV1Dependencies = {}) {
    this.#dependencies = Object.freeze({ ...dependencies });
    Object.freeze(this);
  }

  /** Create a PAdES Baseline B-B or B-T PDF signature using the selected Majik provider. */
  async sign(
    document: Uint8Array,
    signer: PAdESSigner,
    options: PAdESSignOptions,
  ): Promise<PAdESSignResult> {
    return (await this.#service()).sign(document, signer, options);
  }

  /** Verify PAdES B-B/B-T signatures with explicitly supplied signer and TSA cryptographic/trust providers. */
  async verify(
    document: Uint8Array,
    options?: PAdESVerifyOptions,
  ): Promise<readonly PAdESVerificationReport[]> {
    return (await this.#service()).verify(document, options);
  }

  async #service(): Promise<PAdESBaselineService> {
    this.#servicePromise ??= this.#createService();
    return this.#servicePromise;
  }

  async #createService(): Promise<PAdESBaselineService> {
    const pdfBackend =
      this.#dependencies.pdfBackend ?? (await createLibPdfBackend());
    const certificateProvider =
      this.#dependencies.certificateProvider ??
      new NodeX509CertificateProvider();
    return new PAdESBaselineService(pdfBackend, certificateProvider, {
      ...(this.#dependencies.now === undefined
        ? {}
        : { now: this.#dependencies.now }),
    });
  }
}
