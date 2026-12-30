import { createLibPdfBackend } from "../../adapters/libpdf-core/pdf-backend.js";
import { MajikKey, KeyId, KEY_ALGORITHMS } from "@majikah/majik-key";
import { SIGNATURE_HANDLER_REGISTRY } from "@majikah/majik-signature";
import { MajikKeyAdapter } from "../../adapters/majik-key/key-provider.js";
import { createMajikPAdESAdapters } from "../../adapters/majik-signature/pades-adapter.js";
import { ALGORITHM_IDENTIFIER_REGISTRY } from "../../core/crypto/algorithm-registry.js";
import {
  createSigningCapabilityResolver,
  type CapabilityCandidate,
  isEligiblePAdESKeyAlgorithm,
} from "../../core/crypto/capability-resolver.js";
import {
  PADES_CRYPTOGRAPHIC_POLICY_EDITION,
  PADES_STANDARD_EDITION,
} from "../../core/constants.js";
import { SECURITY_LIMITS } from "../../core/security/limits.js";
import { createPAdESSignOptions } from "../../core/utils/constructors.js";
import { normalizeToBytes, type FileLike } from "../../core/utils/file.js";
import { MajikX509CertificateProvider } from "../../adapters/majik-x509/certificate-provider.js";
import {
  createPAdESCertificateSigningRequest,
  type PAdESCertificateSigningRequest,
  type PAdESCertificateSigningRequestOptions,
} from "../../core/certificate/certificate-request.js";
import { createPAdESHybridSigner } from "../../core/pades/hybrid-signer.js";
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
  PAdESHybridSigner,
  PAdESHybridSignerOptions,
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
      dependencies.certificateProvider ?? new MajikX509CertificateProvider();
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

    const options = createPAdESSignOptions(rawOptions);
    const profile = options.profile;
    const requestedKeyId = options.keyId;

    const { keyProvider, signatureAdapter } = createMajikPAdESAdapters(account);
    const eligibleMappings = ALGORITHM_IDENTIFIER_REGISTRY.list().filter((mapping) => {
      const definition = KEY_ALGORITHMS[mapping.keyId as KeyId];
      const lifecycleEligible = isEligiblePAdESKeyAlgorithm(
        mapping.keyId,
        definition,
        options.allowExperimentalAlgorithms === true,
      );
      return lifecycleEligible &&
        mapping.permittedProfiles.includes(profile) &&
        account.hasKey(mapping.keyId as KeyId) &&
        (requestedKeyId === undefined || requestedKeyId === mapping.keyId);
    });

    if (eligibleMappings.length === 0) {
      throw new TypeError(
        requestedKeyId === undefined
          ? "This MajikKey account has no key eligible for the requested PAdES profile."
          : "The requested Majik Key algorithm is not available or profile-eligible in this account.",
      );
    }

    const [document, certificate] = await Promise.all([
      normalizeToBytes(inputDocument, SECURITY_LIMITS.maxPdfDocumentBytes),
      normalizeToBytes(
        options.certificate,
        SECURITY_LIMITS.maxX509CertificateBytes,
      ),
    ]);
    if (document.length === 0 || certificate.length === 0) {
      throw new TypeError("A non-empty PDF and signer certificate are required.");
    }

    const candidates: CapabilityCandidate[] = eligibleMappings.map((mapping) => ({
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

    const signer: PAdESSigner = Object.freeze({
      certificate,
      provider: signatureAdapter.require(selected.keyId),
      keyReference: keyProvider.reference(selected.keyId),
      keyProvider,
    });
    const serviceOptions: PAdESBaselineSignOptions = Object.freeze({
      profile,
      field: options.field,
      ...(options.contentsCapacity === undefined
        ? {}
        : { contentsCapacity: options.contentsCapacity }),
      ...(options.allowExperimentalAlgorithms === undefined
        ? {}
        : { allowExperimentalAlgorithms: options.allowExperimentalAlgorithms }),
      ...(options.timestamp === undefined
        ? {}
        : { timestamp: options.timestamp }),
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
  async createCertificateSigningRequest(
    account: MajikKey,
    options: PAdESCertificateSigningRequestOptions,
  ): Promise<PAdESCertificateSigningRequest> {
    return createPAdESCertificateSigningRequest(account, options);
  }

  /** Bind two issued component certificates to an unlocked account for reuse across signing calls. */
  async signerFromKey(
    account: MajikKey,
    options: PAdESHybridSignerOptions,
  ): Promise<PAdESHybridSigner> {
    return createPAdESHybridSigner(account, options, this.#certificateProvider);
  }

  /** Sign a hybrid PDF using either the account plus certs or a pre-bound signer handle. */
  async signHybrid(
    document: FileLike,
    signerOrAccount: MajikKey | PAdESHybridSigner,
    options: PAdESHybridSignOptions,
  ): Promise<PAdESHybridSignResult> {
    if (signerOrAccount instanceof MajikKey) {
      if (signerOrAccount.isLocked) {
        throw new Error("MajikKey is locked. Unlock it before PAdES hybrid signing.");
      }
      // Fail before loading the PDF backend or reading certificate bytes.
      new MajikKeyAdapter(signerOrAccount).hybridReferences();
      if (options.certificates === undefined) {
        throw new TypeError("Pass both matching certificates when signing with a MajikKey account.");
      }
    } else if (options.certificates !== undefined) {
      throw new TypeError("Do not pass certificates again when signing with a PAdESHybridSigner.");
    }

    return (await this.#hybridService()).sign(document, signerOrAccount, options);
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

  /** Lazily initialize and cache the protocol's hybrid signing service. */
  async #hybridService(): Promise<PAdESHybridSigningService> {
    this.#hybridServicePromise ??= this.#createHybridService();
    return this.#hybridServicePromise;
  }

  /** Create the hybrid service with this handler's injected dependencies. */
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

  /** Lazily initialize and cache the protocol's baseline signing/verification service. */
  async #service(): Promise<PAdESBaselineService> {
    this.#servicePromise ??= this.#createService();
    return this.#servicePromise;
  }

  /** Create the baseline service with this handler's injected dependencies. */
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
