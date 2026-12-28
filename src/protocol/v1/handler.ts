import { createLibPdfBackend } from "../../adapters/libpdf-core/pdf-backend.js";
import { MajikKey, KeyId, KEY_ALGORITHMS } from "@majikah/majik-key";
import { SIGNATURE_HANDLER_REGISTRY } from "@majikah/majik-signature";
import { MajikKeyAdapter } from "../../adapters/majik-key/key-provider.js";
import { MajikSignatureAdapter } from "../../adapters/majik-signature/signer-provider.js";
import { ALGORITHM_IDENTIFIER_REGISTRY } from "../../core/crypto/algorithm-registry.js";
import {
  createSigningCapabilityResolver,
  type CapabilityCandidate,
} from "../../core/crypto/capability-resolver.js";
import {
  PADES_CRYPTOGRAPHIC_POLICY_EDITION,
  PADES_STANDARD_EDITION,
} from "../../core/constants.js";
import { SECURITY_LIMITS } from "../../core/security/limits.js";
import { readPlainDataRecord } from "../../core/security/untrusted-input.js";
import { normalizeToBytes, type FileLike } from "../../core/utils/file.js";
import { createPdfSignatureFieldOptions } from "../../core/utils/constructors.js";
import { NodeX509CertificateProvider } from "../../core/certificate/x509-provider.js";
import type { CertificateProvider } from "../../core/certificate/certificate-provider.js";
import type { PdfBackend } from "../../core/pdf/pdf-backend.js";
import { PAdESBaselineService } from "../../core/pades/baseline-bb-service.js";
import { PAdESHybridSigningService } from "../../core/pades/hybrid-signing-service.js";
import type { PAdESProtocolHandler } from "../protocol-handler.js";
import { MAJIK_PADES_V1 } from "./constants.js";
import type {
  PAdESSigner,
  PAdESBaselineSignOptions,
  PAdESSignOptions,
  PAdESSignResult,
  PAdESVerifyOptions,
  PAdESVerificationReport,
  PAdESHybridSignOptions,
  PAdESHybridSignResult,
  PAdESHybridVerifyOptions,
  PAdESHybridVerificationReport,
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

/** PAdES V1 high-level API and protocol adapter. */
export class MajikPAdESV1 implements PAdESProtocolHandler {
  readonly version = MAJIK_PADES_V1;
  readonly #dependencies: MajikPAdESV1Dependencies;
  readonly #certificateProvider: CertificateProvider;
  #servicePromise: Promise<PAdESBaselineService> | undefined;
  #hybridServicePromise: Promise<PAdESHybridSigningService> | undefined;

  /**
   * @param dependencies PDF, X.509 and clock boundaries for this protocol instance.
   */
  constructor(dependencies: MajikPAdESV1Dependencies = {}) {
    this.#dependencies = Object.freeze({ ...dependencies });
    this.#certificateProvider =
      dependencies.certificateProvider ?? new NodeX509CertificateProvider();
    Object.freeze(this);
  }

  /**
   * Sign a PDF using a directly supplied, unlocked MajikKey account.
   *
   * Key selection is an intersection of Majik Key lifecycle metadata,
   * Majik Signature's registered handler, the CMS/X.509 mapping, the selected
   * PAdES profile, and a matching X.509 certificate public key.
   */
  async sign(
    inputDocument: FileLike,
    account: MajikKey,
    rawOptions: PAdESSignOptions,
  ): Promise<PAdESSignResult> {
    if (!(account instanceof MajikKey)) {
      throw new TypeError("PAdES signing requires a MajikKey account instance.");
    }
    if (account.isLocked) {
      throw new Error("MajikKey is locked. Unlock it before PAdES signing.");
    }

    const options = readPlainDataRecord(
      rawOptions,
      [
        "profile",
        "field",
        "certificate",
        "keyId",
        "contentsCapacity",
        "allowExperimentalAlgorithms",
        "quantumResistanceRequired",
        "timestamp",
      ],
      "PAdES signing options",
    );
    const profile = options.profile;
    if (profile !== "B-B" && profile !== "B-T") {
      throw new TypeError("PAdES signing profile must be B-B or B-T.");
    }
    if (
      options.allowExperimentalAlgorithms !== undefined &&
      typeof options.allowExperimentalAlgorithms !== "boolean"
    ) {
      throw new TypeError("allowExperimentalAlgorithms must be boolean.");
    }
    if (
      options.quantumResistanceRequired !== undefined &&
      typeof options.quantumResistanceRequired !== "boolean"
    ) {
      throw new TypeError("quantumResistanceRequired must be boolean.");
    }
    const requestedKeyId = options.keyId;
    if (requestedKeyId !== undefined && typeof requestedKeyId !== "string") {
      throw new TypeError("keyId must be a Majik Key algorithm identifier.");
    }

    const [document, certificate] = await Promise.all([
      normalizeToBytes(inputDocument, SECURITY_LIMITS.maxPdfDocumentBytes),
      normalizeToBytes(
        options.certificate as FileLike,
        SECURITY_LIMITS.maxX509CertificateBytes,
      ),
    ]);
    if (document.length === 0 || certificate.length === 0) {
      throw new TypeError("A non-empty PDF and signer certificate are required.");
    }

    const keyProvider = new MajikKeyAdapter(account);
    const candidates: CapabilityCandidate[] =
      ALGORITHM_IDENTIFIER_REGISTRY.list()
        .filter((mapping) => {
          const definition = KEY_ALGORITHMS[mapping.keyId as KeyId];
          const lifecycleEligible =
            definition !== undefined &&
            definition.id === mapping.keyId &&
            definition.purpose === "signature" &&
            definition.implemented &&
            (definition.status === "stable" ||
              (definition.status === "experimental" &&
                options.allowExperimentalAlgorithms === true));
          return lifecycleEligible &&
            mapping.permittedProfiles.includes(profile) &&
            account.hasKey(mapping.keyId as KeyId) &&
            (requestedKeyId === undefined || requestedKeyId === mapping.keyId);
        })
        .map((mapping) => ({
          keyReference: keyProvider.reference(mapping.keyId),
          certificate,
        }));

    const resolveCapabilities = createSigningCapabilityResolver({
      keyAlgorithms: KEY_ALGORITHMS,
      signatureHandlers: SIGNATURE_HANDLER_REGISTRY,
      algorithmIdentifiers: ALGORITHM_IDENTIFIER_REGISTRY,
      keyProvider,
      certificateProvider: this.#certificateProvider,
    });
    const capabilities = await resolveCapabilities({
      candidates,
      algorithmPolicy: {
        etsiStandard: "ETSI TS 119 312",
        etsiStandardEdition: PADES_CRYPTOGRAPHIC_POLICY_EDITION,
        padesStandard: "ETSI EN 319 142-1",
        padesEdition: PADES_STANDARD_EDITION,
        profile,
        operation: "sign",
        allowExperimental: options.allowExperimentalAlgorithms === true,
        quantumResistanceRequired: options.quantumResistanceRequired === true,
      },
    });

    const selected = requestedKeyId === undefined
      ? capabilities[0]
      : capabilities.find((capability) => capability.keyId === requestedKeyId);
    if (!selected) {
      throw new TypeError(
        requestedKeyId === undefined
          ? "This MajikKey account has no eligible key/certificate pair for the requested PAdES profile."
          : "The requested Majik Key algorithm is not supported for this PAdES profile or does not match the signer certificate.",
      );
    }

    const signatureAdapter = new MajikSignatureAdapter(
      keyProvider,
      ALGORITHM_IDENTIFIER_REGISTRY,
    );
    const signer: PAdESSigner = Object.freeze({
      certificate,
      provider: signatureAdapter.require(selected.keyId),
      keyReference: keyProvider.reference(selected.keyId),
      keyProvider,
    });
    const serviceOptions: PAdESBaselineSignOptions = Object.freeze({
      profile,
      field: createPdfSignatureFieldOptions(
        options.field as PAdESBaselineSignOptions["field"],
      ),
      ...(options.contentsCapacity === undefined
        ? {}
        : { contentsCapacity: options.contentsCapacity as number }),
      ...(options.allowExperimentalAlgorithms === undefined
        ? {}
        : { allowExperimentalAlgorithms: options.allowExperimentalAlgorithms }),
      ...(options.timestamp === undefined
        ? {}
        : { timestamp: options.timestamp as PAdESBaselineSignOptions["timestamp"] }),
    });
    return (await this.#service()).sign(document, signer, serviceOptions);
  }

  /** Verify PAdES signatures in any supported FileLike input. */
  async verify(
    inputDocument: FileLike,
    options?: PAdESVerifyOptions,
  ): Promise<readonly PAdESVerificationReport[]> {
    const document = await normalizeToBytes(
      inputDocument,
      SECURITY_LIMITS.maxPdfDocumentBytes,
    );
    return (await this.#service()).verify(document, options);
  }

  /** Create serial Ed25519 + ML-DSA-65 signatures using a direct MajikKey account. */
  async signHybrid(
    document: FileLike,
    account: MajikKey,
    options: PAdESHybridSignOptions,
  ): Promise<PAdESHybridSignResult> {
    return (await this.#hybridService()).sign(document, account, options);
  }

  /** Verify both named component signatures in any supported FileLike input. */
  async verifyHybrid(
    inputDocument: FileLike,
    options: PAdESHybridVerifyOptions,
  ): Promise<PAdESHybridVerificationReport> {
    const document = await normalizeToBytes(
      inputDocument,
      SECURITY_LIMITS.maxPdfDocumentBytes,
    );
    return (await this.#hybridService()).verify(document, options);
  }

  async #hybridService(): Promise<PAdESHybridSigningService> {
    this.#hybridServicePromise ??= this.#createHybridService();
    return this.#hybridServicePromise;
  }

  async #createHybridService(): Promise<PAdESHybridSigningService> {
    const pdfBackend =
      this.#dependencies.pdfBackend ?? (await createLibPdfBackend());
    return new PAdESHybridSigningService(
      pdfBackend,
      this.#certificateProvider,
      {
        ...(this.#dependencies.now === undefined
          ? {}
          : { now: this.#dependencies.now }),
      },
    );
  }

  async #service(): Promise<PAdESBaselineService> {
    this.#servicePromise ??= this.#createService();
    return this.#servicePromise;
  }

  async #createService(): Promise<PAdESBaselineService> {
    const pdfBackend =
      this.#dependencies.pdfBackend ?? (await createLibPdfBackend());
    return new PAdESBaselineService(
      pdfBackend,
      this.#certificateProvider,
      {
        ...(this.#dependencies.now === undefined
          ? {}
          : { now: this.#dependencies.now }),
      },
    );
  }
}

Object.freeze(MajikPAdESV1.prototype);
Object.freeze(MajikPAdESV1);
