import { createHash } from "node:crypto";
import type { Asn1Codec } from "../asn1/codec.js";
import type { Asn1Limits } from "../asn1/types.js";
import { DEFAULT_ASN1_LIMITS } from "../asn1/limits.js";
import { strictAsn1Codec } from "../asn1/strict-codec.js";
import type { CertificateProvider } from "../certificate/certificate-provider.js";
import type { CertificateMetadata } from "../certificate/types.js";
import {
  ALGORITHM_IDENTIFIER_REGISTRY,
  AlgorithmIdentifierRegistry,
  MAJIK_ALGORITHM_MAPPINGS,
} from "../crypto/algorithm-registry.js";
import {
  algorithmIdentifierMatches,
  copyAlgorithmIdentifier,
  isValidObjectIdentifier,
  type AlgorithmIdentifier,
} from "../crypto/algorithm-identifiers.js";
import { DIGEST_ALGORITHM_REGISTRY } from "../crypto/digest-registry.js";
import type { SignatureProvider } from "../crypto/signer-provider.js";
import type { PdfBackend } from "../pdf/pdf-backend.js";
import {
  extractPdfSignedBytes,
  snapshotPreparedPdfSignature,
} from "../pdf/byte-range.js";
import type {
  PreparedPdfSignature,
  PdfSignatureSnapshot,
  PdfDocumentSnapshot,
} from "../pdf/types.js";
import {
  evaluatePAdESBaselineBB,
  PADES_CADES_DETACHED_SUBFILTER,
} from "./baseline-bb.js";
import { evaluatePAdESBaselineBT } from "./baseline-bt.js";
import {
  createTimeStampRequest,
  extractTimeStampToken,
} from "../timestamp/rfc3161.js";
import { validateTimeStampToken } from "../timestamp/validator.js";
import { createSignatureTimeStampAttribute } from "../timestamp/attributes.js";
import type {
  PAdESSigner,
  PAdESBaselineSignOptions,
  PAdESSignResult,
  PAdESTimestampOptions,
  PAdESVerifyOptions,
  PAdESVerificationReport,
} from "../../protocol/v1/types.js";
import { KEY_ALGORITHMS, KeyId } from "@majikah/majik-key";
import { SIGNATURE_HANDLER_REGISTRY } from "@majikah/majik-signature";
import {
  createPadesSignedAttributes,
  encodeSignedAttributesForSignature,
  readMessageDigestAttribute,
  readSigningCertificateV2Hash,
} from "../cms/attributes.js";
import {
  encodeCmsSignedData,
  decodeCmsSignedData,
  getDerElementLength,
} from "../cms/codec.js";
import { validatePadesCmsStructure } from "../cms/validate.js";
import {
  CMS_OIDS,
  type CmsAlgorithmIdentifier,
  type CmsSignedData,
  type CmsSignerInfo,
} from "../cms/types.js";
import { UNIVERSAL } from "../cms/asn1-helpers.js";
import { UnsupportedOperationError } from "../errors.js";
import type {
  PAdESDiagnostic,
  VerificationStatus,
} from "../validation/types.js";
import { SECURITY_LIMITS } from "../security/limits.js";
import { createPdfSignatureFieldOptions } from "../utils/constructors.js";
const UNSAFE_CONTROL_CHARACTERS = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/;

const DEFAULT_CONTENTS_CAPACITY = 16 * 1024;

const HYBRID_COMPONENT_PROFILES = Object.freeze(["B-B", "B-T"] as const);
const ALGORITHM_REGISTRY_OVERRIDE = Symbol("pades-algorithm-registry-override");

interface PAdESBaselineServiceOptions {
  readonly codec?: Asn1Codec;
  readonly now?: () => Date;
  readonly [ALGORITHM_REGISTRY_OVERRIDE]?: AlgorithmIdentifierRegistry;
}

interface PAdESHybridBaselineServiceOptions {
  readonly codec?: Asn1Codec;
  readonly now?: () => Date;
}

/**
 * End-to-end PAdES Baseline B-B signing and verification orchestration.
 *
 * PDF parsing/writing, certificate parsing, cryptographic signing, and trust
 * evaluation are injected boundaries. The service owns the CMS/PAdES workflow.
 */
export class PAdESBaselineService {
  readonly #pdf: PdfBackend;
  readonly #certificates: CertificateProvider;
  readonly #codec: Asn1Codec;
  readonly #now: () => Date;
  readonly #algorithmIdentifiers: AlgorithmIdentifierRegistry;

  /** @param pdf PDF parsing and incremental serialization boundary. @param certificates X.509 parsing and key matching. @param options Codec and clock injection for deterministic tests. */
  constructor(
    pdf: PdfBackend,
    certificates: CertificateProvider,
    options: PAdESBaselineServiceOptions = {},
  ) {
    const safeOptions = snapshotBaselineServiceOptions(options);
    this.#pdf = snapshotPdfBackend(pdf);
    this.#certificates = snapshotCertificateProvider(certificates);
    this.#codec = safeOptions.codec;
    this.#now = safeOptions.now;
    this.#algorithmIdentifiers = safeOptions.algorithmIdentifiers;
    Object.freeze(this);
  }

  /** Create a detached CMS signature in a new incremental PDF revision. */
  async sign(
    document: Uint8Array,
    rawSigner: PAdESSigner,
    rawOptions: PAdESBaselineSignOptions,
  ): Promise<PAdESSignResult> {
    assertPdfDocument(document);
    const stableDocument = new Uint8Array(document);
    const options = snapshotSignOptions(rawOptions);
    const signer = snapshotSigner(rawSigner);
    const isBaselineBT = options.profile === "B-T";
    if (options.profile !== "B-B" && !isBaselineBT) {
      throw new UnsupportedOperationError(
        "PAdES " + options.profile + " signing",
      );
    }
    if (isBaselineBT !== (options.timestamp !== undefined)) {
      throw new TypeError(
        isBaselineBT
          ? "PAdES B-T signing requires an explicit RFC 3161 TSA and trust configuration."
          : "Timestamp options are only valid when signing PAdES B-T.",
      );
    }
    const certificate = new Uint8Array(signer.certificate);
    const metadata = await this.#certificates.inspect(certificate);
    this.#assertCertificateTime(metadata, this.#now());
    if (metadata.isCa === true) {
      throw new TypeError(
        "A CA certificate cannot be used as a PAdES end-entity signer certificate.",
      );
    }
    if (
      !metadata.keyUsage.includes("digitalSignature") &&
      !metadata.keyUsage.includes("contentCommitment")
    ) {
      throw new TypeError(
        "The signer certificate must permit digitalSignature or contentCommitment key usage.",
      );
    }

    const keyId = signer.keyReference.keyId;
    const keyDefinition = KEY_ALGORITHMS[keyId as KeyId];
    if (
      !keyDefinition ||
      keyDefinition.id !== keyId ||
      keyDefinition.purpose !== "signature" ||
      !keyDefinition.implemented ||
      (keyDefinition.status !== "stable" &&
        !(
          keyDefinition.status === "experimental" &&
          options.allowExperimentalAlgorithms === true
        ))
    ) {
      throw new TypeError(
        "Majik Key does not expose this key as an eligible implemented signing algorithm: " +
          keyId,
      );
    }

    const handler = SIGNATURE_HANDLER_REGISTRY.get(keyId);
    if (
      !handler ||
      handler.keyId !== keyId ||
      handler.standard !== keyDefinition.standard ||
      handler.status !== keyDefinition.status ||
      signer.provider.id !== "majik-signature:" + keyId
    ) {
      throw new TypeError(
        "PAdES signing requires the matching registered Majik Signature low-level handler.",
      );
    }

    const mapping = this.#algorithmIdentifiers.resolveForKey(keyId);
    if (
      !mapping ||
      !mapping.permittedProfiles.includes(options.profile) ||
      mapping.digestAlgorithms.length !== 1 ||
      !DIGEST_ALGORITHM_REGISTRY.get(mapping.digestAlgorithms[0]!)
    ) {
      throw new TypeError(
        "The selected Majik Key algorithm has no single registered digest mapping for PAdES " +
          options.profile +
          ".",
      );
    }
    const digestAlgorithmOid = mapping.digestAlgorithms[0]!;
    const digestDescriptor =
      DIGEST_ALGORITHM_REGISTRY.require(digestAlgorithmOid);
    if (
      !algorithmIdentifierMatches(
        signer.provider.algorithm,
        mapping.signatureAlgorithm,
      )
    ) {
      throw new TypeError(
        "SignatureProvider AlgorithmIdentifier does not match the selected Majik Key mapping.",
      );
    }
    if (
      !algorithmIdentifierMatches(
        metadata.publicKeyAlgorithm,
        mapping.subjectPublicKeyInfoAlgorithm,
      )
    ) {
      throw new TypeError(
        "Signer certificate SubjectPublicKeyInfo algorithm does not match the selected Majik Key algorithm.",
      );
    }
    const publicKeyResult = await signer.keyProvider.getPublicKey(signer.keyReference);
    if (
      !(publicKeyResult instanceof Uint8Array) ||
      publicKeyResult.length === 0 ||
      publicKeyResult.length > SECURITY_LIMITS.maxAsn1Bytes
    ) {
      throw new RangeError("KeyProvider public-key output is invalid or exceeds the package size ceiling.");
    }
    const publicKey = new Uint8Array(publicKeyResult);
    if (!(await this.#certificates.matchesPublicKey(certificate, publicKey))) {
      throw new TypeError(
        "Signer certificate public key does not match the selected Majik Key.",
      );
    }

    const prepared = await this.#pdf.prepareIncrementalSignature(
      stableDocument,
      options.field,
      options.contentsCapacity ?? DEFAULT_CONTENTS_CAPACITY,
    );
    const signedBytes = getPreparedSignedBytes(prepared);
    const digest = createDigest(digestAlgorithmOid, signedBytes);
    if (digest.length !== digestDescriptor.outputLength) {
      throw new TypeError(
        "The selected digest implementation returned an invalid output length.",
      );
    }
    const certificateHash = hashSha256(certificate);
    const attributes = createPadesSignedAttributes(digest, certificateHash);
    const signedAttributes = encodeSignedAttributesForSignature(
      attributes,
      this.#codec,
    );
    const signatureResult = await signer.provider.sign(
      new Uint8Array(signedAttributes),
      signer.keyReference,
    );
    if (
      !(signatureResult instanceof Uint8Array) ||
      signatureResult.length === 0 ||
      signatureResult.length > SECURITY_LIMITS.maxPdfContentsBytes
    ) {
      throw new RangeError(
        "SignatureProvider must return non-empty signature bytes within the package hard signature byte ceiling.",
      );
    }
    const signature = new Uint8Array(signatureResult);
    if (!(signature instanceof Uint8Array) || signature.length === 0) {
      throw new TypeError(
        "SignatureProvider returned an empty or invalid signature value.",
      );
    }
    const verificationResult = await signer.provider.verify(
      new Uint8Array(signedAttributes),
      new Uint8Array(signature),
      new Uint8Array(metadata.publicKey),
    );
    if (typeof verificationResult !== "boolean") {
      throw new TypeError("SignatureProvider.verify must return a boolean.");
    }
    if (!verificationResult) {
      throw new TypeError(
        "SignatureProvider output does not verify with the supplied signer certificate public key.",
      );
    }
    const timestampAttribute =
      options.timestamp === undefined
        ? undefined
        : await this.#requestSignatureTimestamp(
            signature,
            digestAlgorithmOid,
            options.timestamp,
          );

    const certificateValue = this.#codec.decodeDer(
      certificate,
      DEFAULT_ASN1_LIMITS,
    );
    const issuerNameDer = metadata.issuerNameDer;
    if (!issuerNameDer || issuerNameDer.length === 0) {
      throw new TypeError(
        "CertificateProvider must expose the DER-encoded issuer Name for CMS SignerIdentifier construction.",
      );
    }
    const issuer = this.#codec.decodeDer(issuerNameDer, DEFAULT_ASN1_LIMITS);
    const signatureAlgorithm = toCmsAlgorithmIdentifier(
      signer.provider.algorithm,
      this.#codec,
    );
    const signerInfo: CmsSignerInfo = Object.freeze({
      version: 1,
      signerIdentifier: Object.freeze({
        kind: "issuer-and-serial-number" as const,
        issuer,
        serialNumber: new Uint8Array(metadata.serialNumber),
      }),
      digestAlgorithm: Object.freeze({ oid: digestAlgorithmOid }),
      signedAttributes: attributes,
      signatureAlgorithm,
      signature: new Uint8Array(signature),
      ...(timestampAttribute === undefined
        ? {}
        : { unsignedAttributes: Object.freeze([timestampAttribute]) }),
    });
    const signedData: CmsSignedData = Object.freeze({
      version: 1,
      digestAlgorithms: Object.freeze([
        Object.freeze({ oid: digestAlgorithmOid }),
      ]),
      encapContentInfo: Object.freeze({
        contentType: CMS_OIDS.contentTypeData,
      }),
      certificates: Object.freeze([certificateValue]),
      signerInfos: Object.freeze([signerInfo]),
    });
    const cmsValidation = validatePadesCmsStructure(signedData);
    if (!cmsValidation.valid) {
      throw new TypeError(
        "Generated CMS SignedData failed PAdES validation: " +
          cmsValidation.diagnostics.map((item) => item.code).join(", "),
      );
    }

    const profileInput = {
      subFilter: PADES_CADES_DETACHED_SUBFILTER,
      signedData,
      certificateBindingValid: true,
      certificateKeyMatch: true,
      algorithmAllowed: true,
      messageDigestValid: true,
    };
    const profile = isBaselineBT
      ? evaluatePAdESBaselineBT({ ...profileInput, timestampStatus: "valid" })
      : evaluatePAdESBaselineBB(profileInput);
    if (profile.status !== "conformant") {
      throw new TypeError("Generated signature failed PAdES B-B preflight.");
    }

    const cmsDer = encodeCmsSignedData(signedData, this.#codec);
    const updatedDocument = await this.#pdf.embedSignature(prepared, cmsDer);
    assertPdfDocument(updatedDocument);
    return Object.freeze({
      document: new Uint8Array(updatedDocument),
      profile: options.profile,
      signatureFieldName: prepared.fieldName,
      signatureAlgorithm: copyIdentifier(signer.provider.algorithm),
      digestAlgorithm: Object.freeze({ oid: digestAlgorithmOid }),
      revision: prepared.revision,
    });
  }

  async #requestSignatureTimestamp(
    signature: Uint8Array,
    digestAlgorithmOid: string,
    options: PAdESTimestampOptions,
  ): Promise<import("../cms/types.js").CmsAttribute> {
    const timeoutMs = options.timeoutMs;
    if (
      !Number.isSafeInteger(timeoutMs) ||
      timeoutMs < 100 ||
      timeoutMs > 120_000
    ) {
      throw new RangeError(
        "RFC 3161 TSA timeoutMs must be between 100 and 120000 milliseconds.",
      );
    }
    const maxAttempts = options.maxAttempts ?? 1;
    if (
      !Number.isSafeInteger(maxAttempts) ||
      maxAttempts < 1 ||
      maxAttempts > 3
    ) {
      throw new RangeError(
        "RFC 3161 maxAttempts must be an integer from 1 to 3.",
      );
    }
    if (options.nonce !== undefined && maxAttempts !== 1) {
      throw new TypeError(
        "A caller-supplied RFC 3161 nonce cannot be reused across retries.",
      );
    }
    if (
      options.signatureProviders.length === 0 ||
      options.trustAnchors.length === 0
    ) {
      throw new TypeError(
        "PAdES B-T signing requires TSA signature providers and explicit trust anchors.",
      );
    }

    let responseDer: Uint8Array | undefined;
    let request: ReturnType<typeof createTimeStampRequest> | undefined;
    for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
      request = createTimeStampRequest(
        {
          digestAlgorithmOid,
          messageImprint: createDigest(digestAlgorithmOid, signature),
          ...(options.policyOid === undefined
            ? {}
            : { policyOid: options.policyOid }),
          ...(attempt === 1 && options.nonce !== undefined
            ? { nonce: options.nonce }
            : {}),
        },
        this.#codec,
      );
      try {
        responseDer = await requestTsaWithTimeout(
          options.tsaProvider,
          request.der,
          timeoutMs,
        );
        break;
      } catch (error: unknown) {
        if (attempt === maxAttempts) {
          throw new TypeError(
            "RFC 3161 TSA transport failed after " +
              attempt +
              " attempt(s): " +
              errorMessage(error),
          );
        }
      }
    }
    if (!responseDer || !request) {
      throw new TypeError("RFC 3161 TSA did not return a response.");
    }

    // A malformed or rejected TSA response is not retried: it is protocol evidence,
    // not a transient transport failure.
    const token = extractTimeStampToken(responseDer, this.#codec);
    const validation = await validateTimeStampToken(token, signature, {
      signatureProviders: options.signatureProviders,
      certificateProvider: this.#certificates,
      trustProvider: options.trustProvider,
      trustAnchors: options.trustAnchors,
      ...(options.intermediates === undefined
        ? {}
        : { intermediates: options.intermediates }),
      expectedRequest: request,
      codec: this.#codec,
    });
    if (validation.status !== "valid") {
      throw new TypeError(
        "RFC 3161 token did not pass signature, imprint, certificate, and trust validation: " +
          validation.diagnostics
            .map((item) => item.code + ": " + item.message)
            .join("; "),
      );
    }
    return createSignatureTimeStampAttribute(token, this.#codec);
  }

  /** Verify every recognized PDF signature and preserve separate trust/profile results. */
  async verify(
    rawDocument: Uint8Array,
    options: PAdESVerifyOptions = {},
  ): Promise<readonly PAdESVerificationReport[]> {
    assertPdfDocument(rawDocument);
    const document = new Uint8Array(rawDocument);
    const safeOptions = snapshotVerifyOptions(options);
    const snapshot = await this.#pdf.inspect(document);
    const reports: PAdESVerificationReport[] = [];
    for (const signature of snapshot.signatures) {
      reports.push(
        await this.#verifyOne(
          document,
          snapshot.revisionCount,
          signature,
          safeOptions,
        ),
      );
    }
    return Object.freeze(reports);
  }

  async #verifyOne(
    document: Uint8Array,
    documentRevisionCount: number,
    signature: PdfSignatureSnapshot,
    options: PAdESVerifyOptions,
  ): Promise<PAdESVerificationReport> {
    const diagnostics: PAdESDiagnostic[] = [];
    const addDiagnostic = (
      code: string,
      message: string,
      severity: "info" | "warning" | "error" = "warning",
    ): void => {
      diagnostics.push(Object.freeze({ code, message, severity }));
    };

    let pdfIntegrity: VerificationStatus = "indeterminate";
    let cryptographicSignature: VerificationStatus = "indeterminate";
    let certificatePath: VerificationStatus = "indeterminate";
    let timestampStatus: VerificationStatus = "unsupported";
    let hasTimestampAttributes = false;
    let profileConformance: VerificationStatus = "indeterminate";
    let algorithmAllowed: boolean | undefined;
    let certificateBindingValid: boolean | undefined;
    let certificateKeyMatch: boolean | undefined;
    let messageDigestValid: boolean | undefined;
    let signatureAlgorithm: AlgorithmIdentifier | undefined;
    let digestAlgorithm: AlgorithmIdentifier | undefined;

    try {
      const revisionLength = signature.byteRange[2] + signature.byteRange[3];
      const gap = {
        start: signature.byteRange[1],
        end: signature.byteRange[2],
      };
      const signedBytes = extractPdfSignedBytes(
        document,
        signature.byteRange,
        revisionLength,
        gap,
      );
      const derLength = getDerElementLength(signature.contents);
      assertZeroPadding(signature.contents, derLength);
      const signedData = decodeCmsSignedData(
        signature.contents.subarray(0, derLength),
        this.#codec,
      );
      const signer =
        signedData.signerInfos.length === 1
          ? signedData.signerInfos[0]
          : undefined;
      if (!signer) {
        throw new TypeError(
          "PAdES PDF signature must contain exactly one CMS SignerInfo.",
        );
      }
      const timestampAttributes = (signer.unsignedAttributes ?? []).filter(
        (attribute) =>
          attribute.oid === CMS_OIDS.attributeSignatureTimeStampToken,
      );
      hasTimestampAttributes = timestampAttributes.length > 0;

      signatureAlgorithm = fromCmsAlgorithmIdentifier(
        signer.signatureAlgorithm,
        this.#codec,
      );
      digestAlgorithm = fromCmsAlgorithmIdentifier(
        signer.digestAlgorithm,
        this.#codec,
      );
      const cmsStructure = validatePadesCmsStructure(signedData);
      if (!cmsStructure.valid) {
        addDiagnostic(
          "CMS_STRUCTURE_INVALID",
          cmsStructure.diagnostics.map((item) => item.code).join(", "),
          "error",
        );
      }

      const digestDescriptor = DIGEST_ALGORITHM_REGISTRY.get(
        signer.digestAlgorithm.oid,
      );
      if (
        !digestDescriptor ||
        signer.digestAlgorithm.parameters !== undefined
      ) {
        addDiagnostic(
          "DIGEST_UNSUPPORTED",
          "The CMS digest algorithm is not registered or has unsupported parameters.",
          "error",
        );
        pdfIntegrity = "unsupported";
        messageDigestValid = undefined;
      } else {
        const expectedDigest = createDigest(
          signer.digestAlgorithm.oid,
          signedBytes,
        );
        const actualDigest = readMessageDigestAttribute(
          signer.signedAttributes ?? [],
        );
        messageDigestValid =
          expectedDigest.length === digestDescriptor.outputLength &&
          actualDigest.length === digestDescriptor.outputLength &&
          equalBytes(expectedDigest, actualDigest);
        pdfIntegrity = messageDigestValid ? "valid" : "invalid";
        if (!messageDigestValid)
          addDiagnostic(
            "PDF_BYTE_RANGE_DIGEST_MISMATCH",
            "The signed messageDigest attribute does not match the PDF ByteRange bytes.",
            "error",
          );
      }

      const certificateHash = readSigningCertificateV2Hash(
        signer.signedAttributes ?? [],
      );
      const signerCertificate = await this.#findSignerCertificate(
        signedData,
        certificateHash,
      );
      certificateBindingValid = signerCertificate !== undefined;
      if (!signerCertificate) {
        addDiagnostic(
          "SIGNER_CERTIFICATE_NOT_FOUND",
          "No embedded X.509 certificate matches the signingCertificateV2 certificate hash.",
          "error",
        );
      } else {
        certificateBindingValid = certificateIdentifierMatches(
          signer.signerIdentifier,
          signerCertificate.metadata,
          this.#codec,
        );
        const certificateUsageValid =
          signerCertificate.metadata.isCa !== true &&
          (signerCertificate.metadata.keyUsage.includes("digitalSignature") ||
            signerCertificate.metadata.keyUsage.includes("contentCommitment"));
        if (!certificateUsageValid) {
          certificateKeyMatch = false;
          addDiagnostic(
            "SIGNER_CERTIFICATE_KEY_USAGE",
            "The signer certificate does not permit digitalSignature or contentCommitment usage.",
            "error",
          );
        }
        if (!certificateBindingValid) {
          addDiagnostic(
            "SIGNER_IDENTIFIER_MISMATCH",
            "CMS SignerIdentifier does not identify the certificate bound by signingCertificateV2.",
            "error",
          );
        }

        const provider = (options.signatureProviders ?? []).find((candidate) =>
          cmsAlgorithmMatchesProvider(
            signer.signatureAlgorithm,
            candidate,
            this.#codec,
          ),
        );
        const mapping = this.#algorithmIdentifiers.resolveIdentifier(
          fromCmsAlgorithmIdentifier(signer.signatureAlgorithm, this.#codec),
        );
        const mappedKeyDefinition =
          mapping === undefined
            ? undefined
            : KEY_ALGORITHMS[mapping.keyId as KeyId];
        const mappedLifecycleAllowed =
          mappedKeyDefinition !== undefined &&
          mappedKeyDefinition.purpose === "signature" &&
          mappedKeyDefinition.implemented &&
          (mappedKeyDefinition.status === "stable" ||
            (mappedKeyDefinition.status === "experimental" &&
              options.allowExperimentalAlgorithms === true));
        const mappedCertificateKeyMatch =
          mapping !== undefined &&
          algorithmIdentifierMatches(
            signerCertificate.metadata.publicKeyAlgorithm,
            mapping.subjectPublicKeyInfoAlgorithm,
          );
        const mappedAllowed =
          mapping !== undefined &&
          mappedLifecycleAllowed &&
          mapping.permittedProfiles.includes(
            hasTimestampAttributes ? "B-T" : "B-B",
          ) &&
          mapping.digestAlgorithms.includes(signer.digestAlgorithm.oid) &&
          signer.digestAlgorithm.parameters === undefined &&
          mappedCertificateKeyMatch;
        const externallyAllowed =
          mapping === undefined &&
          (options.additionalPermittedAlgorithms ?? []).some((allowed) =>
            algorithmIdentifierMatches(
              allowed,
              fromCmsAlgorithmIdentifier(
                signer.signatureAlgorithm,
                this.#codec,
              ),
            ),
          );
        algorithmAllowed = mappedAllowed || externallyAllowed;
        certificateKeyMatch =
          mappedCertificateKeyMatch ||
          (mapping === undefined && externallyAllowed)
            ? undefined
            : false;

        if (!algorithmAllowed) {
          addDiagnostic(
            "SIGNATURE_ALGORITHM_NOT_PERMITTED",
            "The CMS signature algorithm is not enabled by the Majik registry or the caller's explicit external-algorithm policy.",
            "error",
          );
        }

        if (!provider) {
          cryptographicSignature = "unsupported";
          addDiagnostic(
            "SIGNATURE_PROVIDER_UNAVAILABLE",
            "No explicitly registered SignatureProvider matches the exact CMS signature AlgorithmIdentifier.",
            "warning",
          );
        } else {
          try {
            const signedAttributes = encodeSignedAttributesForSignature(
              signer.signedAttributes ?? [],
              this.#codec,
            );
            const verified = await provider.verify(
              signedAttributes,
              signer.signature,
              signerCertificate.metadata.publicKey,
            );
            cryptographicSignature = verified ? "valid" : "invalid";
            certificateKeyMatch = verified && certificateUsageValid;
            if (!verified)
              addDiagnostic(
                "CRYPTOGRAPHIC_SIGNATURE_INVALID",
                "The CMS signature value does not verify with the embedded signer's public key.",
                "error",
              );
          } catch (error: unknown) {
            cryptographicSignature = "indeterminate";
            addDiagnostic(
              "SIGNATURE_PROVIDER_ERROR",
              errorMessage(error),
              "warning",
            );
          }
        }

        certificatePath = await this.#validateTrust(
          signerCertificate.der,
          signerCertificate.metadata,
          options,
          addDiagnostic,
        );
      }

      if (hasTimestampAttributes) {
        timestampStatus = "valid";
        for (const attribute of timestampAttributes) {
          if (attribute.values.length !== 1) {
            timestampStatus = "invalid";
            addDiagnostic(
              "SIGNATURE_TIMESTAMP_ATTRIBUTE_CARDINALITY",
              "Each signature-time-stamp attribute must contain exactly one TimeStampToken value.",
              "error",
            );
            continue;
          }
          try {
            const tokenDer = this.#codec.encodeDer(attribute.values[0]!);
            const timestampValidation = await validateTimeStampToken(
              tokenDer,
              signer.signature,
              {
                signatureProviders: options.timestampSignatureProviders ?? [],
                certificateProvider: this.#certificates,
                ...(options.timestampTrustProvider === undefined
                  ? {}
                  : { trustProvider: options.timestampTrustProvider }),
                ...(options.timestampTrustAnchors === undefined
                  ? {}
                  : { trustAnchors: options.timestampTrustAnchors }),
                ...(options.timestampIntermediates === undefined
                  ? {}
                  : { intermediates: options.timestampIntermediates }),
                codec: this.#codec,
              },
            );
            if (timestampValidation.status === "invalid") {
              timestampStatus = "invalid";
            } else if (
              timestampValidation.status === "unsupported" &&
              timestampStatus !== "invalid"
            ) {
              timestampStatus = "unsupported";
            } else if (
              timestampValidation.status === "indeterminate" &&
              timestampStatus === "valid"
            ) {
              timestampStatus = "indeterminate";
            }
            for (const item of timestampValidation.diagnostics) {
              addDiagnostic(item.code, item.message, item.severity);
            }
          } catch (error: unknown) {
            timestampStatus = "invalid";
            addDiagnostic(
              "SIGNATURE_TIMESTAMP_VALIDATION_ERROR",
              errorMessage(error),
              "error",
            );
          }
        }
      }

      const profileInput = {
        subFilter: signature.subFilter,
        signedData,
        certificateBindingValid,
        certificateKeyMatch,
        algorithmAllowed,
        messageDigestValid,
      };
      const profileResult = hasTimestampAttributes
        ? evaluatePAdESBaselineBT({ ...profileInput, timestampStatus })
        : evaluatePAdESBaselineBB(profileInput);
      profileConformance =
        profileResult.status === "conformant"
          ? "valid"
          : profileResult.status === "non-conformant"
            ? "invalid"
            : "indeterminate";
      for (const item of profileResult.diagnostics) {
        addDiagnostic(item.code, item.message, "error");
      }
    } catch (error: unknown) {
      pdfIntegrity = "invalid";
      cryptographicSignature = "indeterminate";
      profileConformance = "invalid";
      addDiagnostic(
        "PADES_SIGNATURE_PARSE_ERROR",
        errorMessage(error),
        "error",
      );
    }

    const documentModifications: VerificationStatus =
      signature.revision === documentRevisionCount ? "valid" : "indeterminate";
    if (documentModifications === "indeterminate") {
      addDiagnostic(
        "LATER_PDF_REVISIONS_PRESENT",
        "The PDF contains later revisions; this B-B verifier does not make a DocMDP-based modification-acceptance determination.",
        "warning",
      );
    }
    if (certificatePath === "indeterminate") {
      addDiagnostic(
        "CERTIFICATE_TRUST_NOT_ESTABLISHED",
        "Certificate trust is indeterminate unless the caller supplies trust anchors, validation time, and a TrustProvider. An embedded signer certificate is not a trust anchor.",
        "warning",
      );
    }
    addDiagnostic(
      "REVOCATION_NOT_EVALUATED",
      "This B-B/B-T verifier does not perform revocation evaluation; no revocation status is asserted.",
      "info",
    );
    if (!hasTimestampAttributes) {
      addDiagnostic(
        "TIMESTAMP_NOT_EVALUATED",
        "No RFC 3161 signature-time-stamp attribute is present; this signature is evaluated as B-B.",
        "info",
      );
    }

    const overall: VerificationStatus =
      pdfIntegrity === "invalid" ||
      cryptographicSignature === "invalid" ||
      profileConformance === "invalid" ||
      (hasTimestampAttributes && timestampStatus === "invalid")
        ? "invalid"
        : pdfIntegrity === "valid" &&
            cryptographicSignature === "valid" &&
            profileConformance === "valid" &&
            (!hasTimestampAttributes || timestampStatus === "valid")
          ? "valid"
          : "indeterminate";

    return Object.freeze({
      signatureFieldName: signature.fieldName,
      pdfIntegrity,
      cryptographicSignature,
      certificatePath,
      revocation: "unsupported",
      timestamp: timestampStatus,
      profileId: hasTimestampAttributes ? "B-T" : "B-B",
      profileEdition: "ETSI EN 319 142-1 V1.3.1 (2026-11)",
      profileConformance,
      documentModifications,
      overall,
      ...(signatureAlgorithm === undefined ? {} : { signatureAlgorithm }),
      ...(digestAlgorithm === undefined ? {} : { digestAlgorithm }),
      diagnostics: Object.freeze(diagnostics),
    });
  }

  async #findSignerCertificate(
    signedData: CmsSignedData,
    expectedHash: Uint8Array,
  ): Promise<
    | { readonly der: Uint8Array; readonly metadata: CertificateMetadata }
    | undefined
  > {
    const matches: {
      readonly der: Uint8Array;
      readonly metadata: CertificateMetadata;
    }[] = [];
    for (const value of signedData.certificates ?? []) {
      if (
        value.tagClass !== 0 ||
        value.tagNumber !== UNIVERSAL.sequence ||
        !value.constructed
      ) {
        continue;
      }
      const der = this.#codec.encodeDer(value);
      if (!equalBytes(hashSha256(der), expectedHash)) continue;
      const metadata = await this.#certificates.inspect(der);
      matches.push({ der, metadata });
    }
    return matches.length === 1 ? matches[0] : undefined;
  }

  async #validateTrust(
    certificate: Uint8Array,
    metadata: CertificateMetadata,
    options: PAdESVerifyOptions,
    addDiagnostic: (
      code: string,
      message: string,
      severity?: "info" | "warning" | "error",
    ) => void,
  ): Promise<VerificationStatus> {
    const provider = options.trustProvider;
    const anchors = options.trustAnchors ?? [];
    const validationTime = options.validationTime;
    if (
      validationTime !== undefined &&
      Number.isFinite(validationTime.getTime()) &&
      (validationTime.getTime() < metadata.notBefore.getTime() ||
        validationTime.getTime() > metadata.notAfter.getTime())
    ) {
      addDiagnostic(
        "SIGNER_CERTIFICATE_EXPIRED",
        "The signer certificate is not valid at the requested validation time.",
        "error",
      );
      return "invalid";
    }
    if (
      !provider ||
      anchors.length === 0 ||
      !validationTime ||
      !Number.isFinite(validationTime.getTime())
    ) {
      addDiagnostic(
        "TRUST_INPUTS_MISSING",
        "Path validation requires an injected TrustProvider, explicit trust anchors, and a valid validationTime.",
      );
      return "indeterminate";
    }
    try {
      const result = await provider.validate({
        certificate: new Uint8Array(certificate),
        intermediates: Object.freeze([...(options.intermediates ?? [])]),
        trustAnchors: Object.freeze([...anchors]),
        validationTime: new Date(validationTime),
      });
      return result.status;
    } catch (error: unknown) {
      addDiagnostic("TRUST_PROVIDER_ERROR", errorMessage(error));
      return "indeterminate";
    }
  }

  #assertCertificateTime(metadata: CertificateMetadata, now: Date): void {
    if (
      !Number.isFinite(now.getTime()) ||
      now.getTime() < metadata.notBefore.getTime() ||
      now.getTime() > metadata.notAfter.getTime()
    ) {
      throw new TypeError("Signer certificate is not currently valid.");
    }
  }
}

function getPreparedSignedBytes(prepared: PreparedPdfSignature): Uint8Array {
  const gap = {
    start: prepared.contentsOffset,
    end: prepared.contentsOffset + prepared.contentsCapacity * 2 + 2,
  };
  return extractPdfSignedBytes(
    prepared.document,
    prepared.byteRange,
    prepared.document.length,
    gap,
  );
}

function createDigest(oid: string, bytes: Uint8Array): Uint8Array {
  const descriptor = DIGEST_ALGORITHM_REGISTRY.require(oid);
  const algorithm = descriptor.name.toLowerCase().replace("-", "");
  return new Uint8Array(createHash(algorithm).update(bytes).digest());
}

function hashSha256(bytes: Uint8Array): Uint8Array {
  return new Uint8Array(createHash("sha256").update(bytes).digest());
}

function toCmsAlgorithmIdentifier(
  value: AlgorithmIdentifier,
  codec: Asn1Codec,
): CmsAlgorithmIdentifier {
  return Object.freeze({
    oid: value.oid,
    ...(value.parameters === undefined
      ? {}
      : { parameters: codec.decodeDer(value.parameters, DEFAULT_ASN1_LIMITS) }),
  });
}

function fromCmsAlgorithmIdentifier(
  value: CmsAlgorithmIdentifier,
  codec: Asn1Codec,
): AlgorithmIdentifier {
  return Object.freeze({
    oid: value.oid,
    ...(value.parameters === undefined
      ? {}
      : { parameters: codec.encodeDer(value.parameters) }),
  });
}

function cmsAlgorithmMatchesProvider(
  actual: CmsAlgorithmIdentifier,
  provider: SignatureProvider,
  codec: Asn1Codec,
): boolean {
  return algorithmIdentifierMatches(
    fromCmsAlgorithmIdentifier(actual, codec),
    provider.algorithm,
  );
}

function copyIdentifier(value: AlgorithmIdentifier): AlgorithmIdentifier {
  return Object.freeze({
    oid: value.oid,
    ...(value.parameters === undefined
      ? {}
      : { parameters: new Uint8Array(value.parameters) }),
  });
}

function certificateIdentifierMatches(
  signerIdentifier: CmsSignerInfo["signerIdentifier"],
  metadata: CertificateMetadata,
  codec: Asn1Codec,
): boolean {
  if (signerIdentifier.kind === "subject-key-identifier") {
    return (
      metadata.subjectKeyIdentifier !== undefined &&
      equalBytes(
        signerIdentifier.subjectKeyIdentifier,
        metadata.subjectKeyIdentifier,
      )
    );
  }
  if (!metadata.issuerNameDer) return false;
  const issuer = codec.decodeDer(metadata.issuerNameDer, DEFAULT_ASN1_LIMITS);
  const issuerBytes = codec.encodeDer(issuer);
  const signerIssuerBytes = codec.encodeDer(signerIdentifier.issuer);
  return (
    equalBytes(issuerBytes, signerIssuerBytes) &&
    equalBytes(
      normalizeSerial(signerIdentifier.serialNumber),
      metadata.serialNumber,
    )
  );
}

function normalizeSerial(value: Uint8Array): Uint8Array {
  let offset = 0;
  while (offset < value.length - 1 && value[offset] === 0) offset += 1;
  return new Uint8Array(value.subarray(offset));
}

function assertZeroPadding(contents: Uint8Array, derLength: number): void {
  for (let index = derLength; index < contents.length; index += 1) {
    if (contents[index] !== 0) {
      throw new TypeError(
        "PDF Contents padding must contain only zero octets.",
      );
    }
  }
}

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) {
    difference |= left[index]! ^ right[index]!;
  }
  return difference === 0;
}

function readPlainDataProperties(
  input: unknown,
  allowed: readonly string[],
  label: string,
): Readonly<Record<string, unknown>> {
  if (typeof input !== "object" || input === null || Array.isArray(input)) {
    throw new TypeError(label + " must be a plain object.");
  }
  let prototype: object | null;
  let descriptors: PropertyDescriptorMap;
  try {
    prototype = Object.getPrototypeOf(input) as object | null;
    descriptors = Object.getOwnPropertyDescriptors(input);
  } catch (error: unknown) {
    throw new TypeError(label + " could not be inspected safely.", { cause: error });
  }
  if (prototype !== Object.prototype && prototype !== null) {
    throw new TypeError(label + " must be a plain object.");
  }
  const result: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
  for (const key of Reflect.ownKeys(descriptors)) {
    if (typeof key !== "string" || !allowed.includes(key)) {
      throw new TypeError(label + " contains an unsupported property.");
    }
    const descriptor = descriptors[key];
    if (!descriptor || !("value" in descriptor)) {
      throw new TypeError(label + " must not contain accessor properties.");
    }
    result[key] = descriptor.value;
  }
  return Object.freeze(result);
}

function readDenseDataArray(
  input: unknown,
  label: string,
  maximum: number,
  required: boolean,
): readonly unknown[] | undefined {
  if (input === undefined && !required) return undefined;
  if (!Array.isArray(input) || input.length > maximum || (required && input.length === 0)) {
    throw new RangeError(label + " must be a dense array within the configured item limit.");
  }
  let descriptors: Record<string, PropertyDescriptor>;
  let keys: readonly PropertyKey[];
  try {
    descriptors = Object.getOwnPropertyDescriptors(input);
    keys = Reflect.ownKeys(input);
  } catch (error: unknown) {
    throw new TypeError(label + " could not be inspected safely.", { cause: error });
  }
  if (keys.length !== input.length + 1 || !keys.includes("length")) {
    throw new TypeError(label + " must not contain symbol or custom properties.");
  }
  const values: unknown[] = [];
  for (let index = 0; index < input.length; index += 1) {
    const descriptor = descriptors[String(index)];
    if (!descriptor || !("value" in descriptor)) {
      throw new TypeError(label + " must not contain holes or accessor elements.");
    }
    values.push(descriptor.value);
  }
  return Object.freeze(values);
}

function readStableDataProperty(input: object, key: string, label: string): unknown {
  let current: object | null = input;
  let depth = 0;
  try {
    while (current !== null && depth < 16) {
      const descriptor = Object.getOwnPropertyDescriptor(current, key);
      if (descriptor) {
        if (!("value" in descriptor)) {
          throw new TypeError(label + " must not be an accessor property.");
        }
        return descriptor.value;
      }
      current = Object.getPrototypeOf(current) as object | null;
      depth += 1;
    }
  } catch (error: unknown) {
    if (error instanceof TypeError && error.message.includes("accessor")) throw error;
    throw new TypeError(label + " could not be inspected safely.", { cause: error });
  }
  throw new TypeError(label + " is missing a required property.");
}

/**
 * Snapshot the readonly SignatureProvider.algorithm contract.
 *
 * Some provider classes expose this readonly property through a prototype
 * getter. Own accessors remain rejected; an inherited getter is evaluated
 * once and its result is validated/copied before any cryptographic operation.
 */
function readSignatureProviderAlgorithm(input: object, label: string): unknown {
  let current: object | null = input;
  let depth = 0;
  try {
    while (current !== null && current !== Object.prototype && depth < 16) {
      const descriptor = Object.getOwnPropertyDescriptor(current, "algorithm");
      if (descriptor) {
        if ("value" in descriptor) return descriptor.value;
        if (current === input || typeof descriptor.get !== "function") {
          throw new TypeError(label + " must not be an own accessor property.");
        }
        return Reflect.apply(descriptor.get, input, []) as unknown;
      }
      current = Object.getPrototypeOf(current) as object | null;
      depth += 1;
    }
  } catch (error: unknown) {
    if (error instanceof TypeError && error.message.includes("accessor")) throw error;
    throw new TypeError(label + " could not be inspected safely.", { cause: error });
  }
  throw new TypeError(label + " is missing a required property.");
}

function readBoundMethod<T extends (...args: never[]) => unknown>(
  input: object,
  key: string,
  label: string,
): T {
  const value = readStableDataProperty(input, key, label);
  if (typeof value !== "function") {
    throw new TypeError(label + " must be a function.");
  }
  return (value as T).bind(input) as T;
}

function snapshotAsn1Limits(input: Asn1Limits): Asn1Limits {
  const value = readPlainDataProperties(input, ["maxBytes", "maxDepth", "maxNodes", "maxValueLength"], "ASN.1 codec limits");
  const limits: Asn1Limits = {
    maxBytes: value.maxBytes as number,
    maxDepth: value.maxDepth as number,
    maxNodes: value.maxNodes as number,
    maxValueLength: value.maxValueLength as number,
  };
  const ceilings: Readonly<Record<keyof Asn1Limits, number>> = Object.freeze({
    maxBytes: SECURITY_LIMITS.maxAsn1Bytes,
    maxDepth: SECURITY_LIMITS.maxAsn1Depth,
    maxNodes: SECURITY_LIMITS.maxAsn1Nodes,
    maxValueLength: SECURITY_LIMITS.maxAsn1Bytes,
  });
  for (const key of Object.keys(ceilings) as (keyof Asn1Limits)[]) {
    const candidate = limits[key];
    if (!Number.isSafeInteger(candidate) || candidate <= 0 || candidate > ceilings[key]) {
      throw new RangeError("ASN.1 codec limit " + key + " must be positive and not exceed " + ceilings[key] + ".");
    }
  }
  return Object.freeze(limits);
}

function snapshotAsn1Codec(input: Asn1Codec): Asn1Codec {
  if (typeof input !== "object" || input === null) {
    throw new TypeError("An Asn1Codec implementation is required.");
  }
  const encode = readBoundMethod<Asn1Codec["encodeDer"]>(input, "encodeDer", "Asn1Codec.encodeDer");
  const decodeDer = readBoundMethod<Asn1Codec["decodeDer"]>(input, "decodeDer", "Asn1Codec.decodeDer");
  const decodeBer = readBoundMethod<Asn1Codec["decodeBer"]>(input, "decodeBer", "Asn1Codec.decodeBer");
  const boundedInput = (bytes: Uint8Array): Uint8Array => {
    if (!(bytes instanceof Uint8Array) || bytes.length > SECURITY_LIMITS.maxAsn1Bytes) {
      throw new RangeError("ASN.1 codec input exceeds the package byte ceiling.");
    }
    return new Uint8Array(bytes);
  };
  const boundedOutput = (bytes: Uint8Array): Uint8Array => {
    if (!(bytes instanceof Uint8Array) || bytes.length === 0 || bytes.length > SECURITY_LIMITS.maxAsn1Bytes) {
      throw new RangeError("ASN.1 codec output is invalid or exceeds the package byte ceiling.");
    }
    return new Uint8Array(bytes);
  };
  return Object.freeze({
    encodeDer(value: import("../asn1/types.js").Asn1Value): Uint8Array { return boundedOutput(encode(value)); },
    decodeDer(bytes: Uint8Array, limits: Asn1Limits): import("../asn1/types.js").Asn1Value { return decodeDer(boundedInput(bytes), snapshotAsn1Limits(limits)); },
    decodeBer(bytes: Uint8Array, limits: Asn1Limits): import("../asn1/types.js").Asn1Value { return decodeBer(boundedInput(bytes), snapshotAsn1Limits(limits)); },
  });
}

function snapshotBaselineServiceOptions(input: PAdESBaselineServiceOptions): Readonly<{
  codec: Asn1Codec;
  now: () => Date;
  algorithmIdentifiers: AlgorithmIdentifierRegistry;
}> {
  if (typeof input !== "object" || input === null || Array.isArray(input)) {
    throw new TypeError("PAdES baseline service options must be a plain object.");
  }
  let prototype: object | null;
  let descriptors: PropertyDescriptorMap;
  try {
    prototype = Object.getPrototypeOf(input) as object | null;
    descriptors = Object.getOwnPropertyDescriptors(input);
  } catch (error: unknown) {
    throw new TypeError("PAdES baseline service options could not be inspected safely.", { cause: error });
  }
  if (prototype !== Object.prototype && prototype !== null) {
    throw new TypeError("PAdES baseline service options must be a plain object.");
  }
  const values: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
  let registry: unknown;
  for (const key of Reflect.ownKeys(descriptors)) {
    const descriptor = descriptors[key as string];
    if (!descriptor || !("value" in descriptor)) {
      throw new TypeError("PAdES baseline service options must not contain accessors.");
    }
    if (key === ALGORITHM_REGISTRY_OVERRIDE) {
      registry = descriptor.value;
    } else if (key === "codec" || key === "now") {
      values[key] = descriptor.value;
    } else {
      throw new TypeError("PAdES baseline service options contain an unsupported property.");
    }
  }
  const codec = values.codec === undefined ? strictAsn1Codec : snapshotAsn1Codec(values.codec as Asn1Codec);
  const clockValue = values.now;
  if (clockValue !== undefined && typeof clockValue !== "function") {
    throw new TypeError("PAdES baseline clock must be a function.");
  }
  const clock = clockValue as (() => Date) | undefined;
  const now = (): Date => {
    const value = clock === undefined ? new Date() : clock();
    if (!(value instanceof Date) || !Number.isFinite(value.getTime())) {
      throw new TypeError("PAdES baseline clock must return a valid Date.");
    }
    return new Date(value.getTime());
  };
  if (registry !== undefined && !(registry instanceof AlgorithmIdentifierRegistry)) {
    throw new TypeError("Internal PAdES algorithm-registry override is invalid.");
  }
  return Object.freeze({
    codec,
    now,
    algorithmIdentifiers: (registry as AlgorithmIdentifierRegistry | undefined) ?? ALGORITHM_IDENTIFIER_REGISTRY,
  });
}
function snapshotPdfByteRange(input: unknown, expectedByteLength: number, label: string): PdfSignatureSnapshot["byteRange"] {
  const offsets = readDenseDataArray(input, label, 4, true)!;
  if (offsets.length !== 4 || offsets.some((offset) => !Number.isSafeInteger(offset) || (offset as number) < 0 || (offset as number) > expectedByteLength)) {
    throw new TypeError(label + " must contain exactly four bounded integer offsets.");
  }
  const start = offsets[0] as number;
  const firstLength = offsets[1] as number;
  const secondOffset = offsets[2] as number;
  const secondLength = offsets[3] as number;
  if (start !== 0 || firstLength < 1 || secondOffset - firstLength < 2 || secondLength < 1 || !Number.isSafeInteger(secondOffset + secondLength) || secondOffset + secondLength > expectedByteLength) {
    throw new RangeError(label + " does not describe a valid bounded PDF signed-byte range.");
  }
  return Object.freeze([start, firstLength, secondOffset, secondLength]) as PdfSignatureSnapshot["byteRange"];
}
function snapshotPdfDocumentSnapshot(input: PdfDocumentSnapshot, expectedByteLength: number): PdfDocumentSnapshot {
  const value = readPlainDataProperties(
    input,
    ["pdfVersion", "byteLength", "revisionCount", "encrypted", "signatures", "documentTimeStamps", "fields"],
    "PdfDocumentSnapshot",
  );
  if (
    typeof value.pdfVersion !== "string" || value.pdfVersion.length === 0 || value.pdfVersion.length > 16 || UNSAFE_CONTROL_CHARACTERS.test(value.pdfVersion) ||
    !Number.isSafeInteger(value.byteLength) || value.byteLength !== expectedByteLength ||
    !Number.isSafeInteger(value.revisionCount) || (value.revisionCount as number) < 1 || (value.revisionCount as number) > SECURITY_LIMITS.maxPdfIndirectObjects ||
    typeof value.encrypted !== "boolean"
  ) {
    throw new TypeError("PdfBackend.inspect returned an invalid document snapshot header.");
  }
  if (!Array.isArray(value.signatures)) {
    throw new TypeError("PdfBackend.inspect must return a signatures array.");
  }
  const signatureValues = readDenseDataArray(value.signatures, "PDF signatures", SECURITY_LIMITS.maxPdfSignatures, false)!;
  const signatures: PdfSignatureSnapshot[] = signatureValues.map((item: unknown) => {
    const signature = readPlainDataProperties(
      item,
      ["fieldName", "subFilter", "byteRange", "contents", "signerInfoCount", "revision", "fieldLock", "docMdpPermission"],
      "PDF signature snapshot",
    );
    if (
      typeof signature.fieldName !== "string" || signature.fieldName.length === 0 || signature.fieldName.length > SECURITY_LIMITS.maxPdfFieldNameLength || UNSAFE_CONTROL_CHARACTERS.test(signature.fieldName) ||
      typeof signature.subFilter !== "string" || signature.subFilter.length === 0 || signature.subFilter.length > 128 || UNSAFE_CONTROL_CHARACTERS.test(signature.subFilter) ||
      !(signature.contents instanceof Uint8Array) || signature.contents.length === 0 || signature.contents.length > SECURITY_LIMITS.maxPdfContentsBytes ||
      signature.signerInfoCount !== 1 ||
      !Number.isSafeInteger(signature.revision) || (signature.revision as number) < 1 || (signature.revision as number) > (value.revisionCount as number)
    ) {
      throw new TypeError("PdfBackend.inspect returned an invalid or oversized signature snapshot.");
    }
    const byteRange = snapshotPdfByteRange(signature.byteRange, expectedByteLength, "PDF signature ByteRange");
    let fieldLock: PdfSignatureSnapshot["fieldLock"];
    if (signature.fieldLock !== undefined) {
      const lock = readPlainDataProperties(signature.fieldLock, ["action", "fields"], "PDF FieldMDP lock");
      if (lock.action !== "All" && lock.action !== "Include" && lock.action !== "Exclude") {
        throw new TypeError("PDF FieldMDP action is invalid.");
      }
      if (!Array.isArray(lock.fields)) {
        throw new TypeError("PDF FieldMDP fields must be an array.");
      }
      const lockedFields = readDenseDataArray(lock.fields, "PDF FieldMDP fields", SECURITY_LIMITS.maxCollectionItems, false)!;
      const fields = Object.freeze(lockedFields.map((name: unknown) => {
        if (typeof name !== "string" || name.length === 0 || name.length > SECURITY_LIMITS.maxPdfFieldNameLength || UNSAFE_CONTROL_CHARACTERS.test(name)) {
          throw new TypeError("PDF FieldMDP field name is invalid or oversized.");
        }
        return name;
      }));
      fieldLock = Object.freeze({ action: lock.action, fields });
    }
    const permission = signature.docMdpPermission;
    if (permission !== undefined && permission !== 1 && permission !== 2 && permission !== 3) {
      throw new TypeError("PDF DocMDP permission must be 1, 2, or 3.");
    }
    return Object.freeze({
      fieldName: signature.fieldName,
      subFilter: signature.subFilter,
      byteRange,
      contents: new Uint8Array(signature.contents),
      signerInfoCount: signature.signerInfoCount as number,
      revision: signature.revision as number,
      ...(fieldLock === undefined ? {} : { fieldLock }),
      ...(permission === undefined ? {} : { docMdpPermission: permission }),
    });
  });
  const timestampValues = readDenseDataArray(value.documentTimeStamps, "PDF document timestamps", SECURITY_LIMITS.maxPdfSignatures, false);
  const documentTimeStamps = timestampValues === undefined ? undefined : Object.freeze(timestampValues.map((item: unknown) => {
    const timestamp = readPlainDataProperties(item, ["fieldName", "subFilter", "byteRange", "contents", "revision"], "PDF document timestamp snapshot");
    if (
      typeof timestamp.fieldName !== "string" || timestamp.fieldName.length === 0 || timestamp.fieldName.length > SECURITY_LIMITS.maxPdfFieldNameLength || UNSAFE_CONTROL_CHARACTERS.test(timestamp.fieldName) ||
      timestamp.subFilter !== "ETSI.RFC3161" ||
      !(timestamp.contents instanceof Uint8Array) || timestamp.contents.length === 0 || timestamp.contents.length > SECURITY_LIMITS.maxPdfContentsBytes ||
      !Number.isSafeInteger(timestamp.revision) || (timestamp.revision as number) < 1 || (timestamp.revision as number) > (value.revisionCount as number)
    ) {
      throw new TypeError("PdfBackend.inspect returned an invalid or oversized document timestamp snapshot.");
    }
    const byteRange = snapshotPdfByteRange(timestamp.byteRange, expectedByteLength, "PDF timestamp ByteRange");
    return Object.freeze({
      fieldName: timestamp.fieldName,
      subFilter: "ETSI.RFC3161" as const,
      byteRange,
      contents: new Uint8Array(timestamp.contents),
      revision: timestamp.revision as number,
    });
  }));
  if (!Array.isArray(value.fields)) {
    throw new TypeError("PdfBackend.inspect must return a fields array.");
  }
  const rawFields = readDenseDataArray(value.fields, "PDF fields", SECURITY_LIMITS.maxCollectionItems, false)!;
  const fields = Object.freeze(rawFields.map((field: unknown) => createPdfSignatureFieldOptions(field as PAdESBaselineSignOptions["field"])));
  return Object.freeze({
    pdfVersion: value.pdfVersion,
    byteLength: value.byteLength as number,
    revisionCount: value.revisionCount as number,
    encrypted: value.encrypted,
    signatures: Object.freeze(signatures),
    ...(documentTimeStamps === undefined ? {} : { documentTimeStamps }),
    fields,
  });
}
function assertPreparedPdfSignatureUnchanged(
  expected: PreparedPdfSignature,
  candidate: PreparedPdfSignature,
): void {
  const actual = snapshotPreparedPdfSignature(candidate);
  if (
    actual.fieldName !== expected.fieldName ||
    actual.contentsOffset !== expected.contentsOffset ||
    actual.contentsCapacity !== expected.contentsCapacity ||
    actual.revision !== expected.revision ||
    actual.byteRange.some((offset, index) => offset !== expected.byteRange[index]) ||
    !equalBytes(actual.document, expected.document)
  ) {
    throw new TypeError("Prepared PDF signature changed after the backend returned it.");
  }
}

function snapshotPdfBackend(input: PdfBackend): PdfBackend {
  if (typeof input !== "object" || input === null) {
    throw new TypeError("A PdfBackend instance is required.");
  }
  const inspectRaw = readBoundMethod<PdfBackend["inspect"]>(input, "inspect", "PdfBackend.inspect");
  const prepareRaw = readBoundMethod<PdfBackend["prepareIncrementalSignature"]>(input, "prepareIncrementalSignature", "PdfBackend.prepareIncrementalSignature");
  const embedRaw = readBoundMethod<PdfBackend["embedSignature"]>(input, "embedSignature", "PdfBackend.embedSignature");
  const preparedBySnapshot = new WeakMap<PreparedPdfSignature, PreparedPdfSignature>();
  const inspect: PdfBackend["inspect"] = async (document) => {
    assertPdfDocument(document);
    const stable = new Uint8Array(document);
    return snapshotPdfDocumentSnapshot(await inspectRaw(stable), stable.length);
  };
  const prepareIncrementalSignature: PdfBackend["prepareIncrementalSignature"] = async (document, field, capacity) => {
    assertPdfDocument(document);
    if (!Number.isSafeInteger(capacity) || capacity < 1 || capacity > SECURITY_LIMITS.maxPdfContentsBytes) {
      throw new RangeError("PDF signature Contents capacity exceeds the package hard ceiling.");
    }
    const rawPrepared = await prepareRaw(
      new Uint8Array(document),
      createPdfSignatureFieldOptions(field),
      capacity,
    );
    const safePrepared = snapshotPreparedPdfSignature(rawPrepared);
    preparedBySnapshot.set(safePrepared, rawPrepared);
    return safePrepared;
  };
  const embedSignature: PdfBackend["embedSignature"] = async (prepared, cms) => {
    const rawPrepared = preparedBySnapshot.get(prepared);
    if (!rawPrepared) {
      throw new TypeError("PDF signature revision was not prepared by this backend instance.");
    }
    assertPreparedPdfSignatureUnchanged(prepared, rawPrepared);
    if (!(cms instanceof Uint8Array) || cms.length === 0 || cms.length > SECURITY_LIMITS.maxAsn1Bytes) {
      throw new RangeError("CMS SignedData must be non-empty DER bytes within the package ASN.1 ceiling.");
    }
    preparedBySnapshot.delete(prepared);
    const result = await embedRaw(rawPrepared, new Uint8Array(cms));
    assertPdfDocument(result);
    return new Uint8Array(result);
  };
  return Object.freeze({ inspect, prepareIncrementalSignature, embedSignature });
}

function snapshotCertificateProvider(input: CertificateProvider): CertificateProvider {
  if (typeof input !== "object" || input === null) {
    throw new TypeError("A CertificateProvider instance is required.");
  }
  const inspectRaw = readBoundMethod<CertificateProvider["inspect"]>(input, "inspect", "CertificateProvider.inspect");
  const matchesRaw = readBoundMethod<CertificateProvider["matchesPublicKey"]>(input, "matchesPublicKey", "CertificateProvider.matchesPublicKey");
  const inspect: CertificateProvider["inspect"] = async (certificate) => {
    if (!(certificate instanceof Uint8Array) || certificate.length === 0 || certificate.length > 1024 * 1024) {
      throw new RangeError("X.509 certificate input must be non-empty DER bytes within 1 MiB.");
    }
    return snapshotCertificateMetadata(await inspectRaw(new Uint8Array(certificate)));
  };
  const matchesPublicKey: CertificateProvider["matchesPublicKey"] = async (certificate, publicKey) => {
    if (!(certificate instanceof Uint8Array) || certificate.length === 0 || certificate.length > 1024 * 1024 ||
        !(publicKey instanceof Uint8Array) || publicKey.length === 0 || publicKey.length > SECURITY_LIMITS.maxAsn1Bytes) {
      throw new RangeError("Certificate/public-key comparison inputs exceed supported bounds.");
    }
    const result = await matchesRaw(new Uint8Array(certificate), new Uint8Array(publicKey));
    if (typeof result !== "boolean") {
      throw new TypeError("CertificateProvider.matchesPublicKey must return a boolean.");
    }
    return result;
  };
  return Object.freeze({ inspect, matchesPublicKey });
}

function snapshotCertificateMetadata(input: CertificateMetadata): CertificateMetadata {
  const value = readPlainDataProperties(
    input,
    [
      "subject", "issuer", "serialNumber", "notBefore", "notAfter",
      "publicKeyAlgorithm", "publicKey", "keyUsage", "isCa",
      "issuerNameDer", "subjectKeyIdentifier", "subjectNameDer",
      "extendedKeyUsage", "extendedKeyUsageCritical",
    ],
    "CertificateMetadata",
  );
  const boundedText = (candidate: unknown, label: string, maximum: number): string => {
    if (typeof candidate !== "string" || candidate.length === 0 || candidate.length > maximum || UNSAFE_CONTROL_CHARACTERS.test(candidate)) {
      throw new TypeError(label + " must be a bounded string without unsafe control characters.");
    }
    return candidate;
  };
  const copyBytes = (candidate: unknown, label: string, maximum: number, required: boolean): Uint8Array | undefined => {
    if (candidate === undefined && !required) return undefined;
    if (!(candidate instanceof Uint8Array) || candidate.length === 0 || candidate.length > maximum) {
      throw new RangeError(label + " must be non-empty byte data within its size limit.");
    }
    return new Uint8Array(candidate);
  };
  const date = (candidate: unknown, label: string): Date => {
    if (!(candidate instanceof Date) || !Number.isFinite(candidate.getTime())) {
      throw new TypeError(label + " must be a valid Date.");
    }
    return new Date(candidate.getTime());
  };
  const notBefore = date(value.notBefore, "Certificate notBefore");
  const notAfter = date(value.notAfter, "Certificate notAfter");
  if (notAfter.getTime() <= notBefore.getTime()) {
    throw new RangeError("Certificate validity interval is empty or inverted.");
  }
  const serialNumber = copyBytes(value.serialNumber, "Certificate serialNumber", 128, true)!;
  const publicKey = copyBytes(value.publicKey, "Certificate publicKey", SECURITY_LIMITS.maxAsn1Bytes, true)!;
  const publicKeyAlgorithmRecord = readPlainDataProperties(value.publicKeyAlgorithm, ["oid", "parameters"], "Certificate SubjectPublicKeyInfo AlgorithmIdentifier");
  if (typeof publicKeyAlgorithmRecord.oid !== "string" || (publicKeyAlgorithmRecord.parameters !== undefined && !(publicKeyAlgorithmRecord.parameters instanceof Uint8Array))) {
    throw new TypeError("Certificate publicKeyAlgorithm is malformed.");
  }
  const publicKeyAlgorithm = copyAlgorithmIdentifier({
    oid: publicKeyAlgorithmRecord.oid,
    ...(publicKeyAlgorithmRecord.parameters === undefined ? {} : { parameters: new Uint8Array(publicKeyAlgorithmRecord.parameters as Uint8Array) }),
  });
  const usages = readDenseDataArray(value.keyUsage, "Certificate keyUsage", 32, true)!;
  const keyUsage = Object.freeze(usages.map((candidate: unknown) => boundedText(candidate, "Certificate keyUsage entry", 64)));
  const extended = readDenseDataArray(value.extendedKeyUsage, "Certificate extendedKeyUsage", 64, false);
  const extendedKeyUsage = extended === undefined
    ? undefined
    : Object.freeze(extended.map((candidate: unknown) => boundedText(candidate, "Certificate extendedKeyUsage OID", 256)));
  if (value.isCa !== undefined && typeof value.isCa !== "boolean") {
    throw new TypeError("Certificate isCa must be a boolean when present.");
  }
  if (value.extendedKeyUsageCritical !== undefined && typeof value.extendedKeyUsageCritical !== "boolean") {
    throw new TypeError("Certificate extendedKeyUsageCritical must be a boolean when present.");
  }
  return Object.freeze({
    subject: boundedText(value.subject, "Certificate subject", 4096),
    issuer: boundedText(value.issuer, "Certificate issuer", 4096),
    serialNumber,
    notBefore,
    notAfter,
    publicKeyAlgorithm,
    publicKey,
    keyUsage,
    ...(value.isCa === undefined ? {} : { isCa: value.isCa }),
    ...(value.issuerNameDer === undefined ? {} : { issuerNameDer: copyBytes(value.issuerNameDer, "Certificate issuerNameDer", 1024 * 1024, true)! }),
    ...(value.subjectKeyIdentifier === undefined ? {} : { subjectKeyIdentifier: copyBytes(value.subjectKeyIdentifier, "Certificate subjectKeyIdentifier", 1024, true)! }),
    ...(value.subjectNameDer === undefined ? {} : { subjectNameDer: copyBytes(value.subjectNameDer, "Certificate subjectNameDer", 1024 * 1024, true)! }),
    ...(extendedKeyUsage === undefined ? {} : { extendedKeyUsage }),
    ...(value.extendedKeyUsageCritical === undefined ? {} : { extendedKeyUsageCritical: value.extendedKeyUsageCritical }),
  });
}
function snapshotSignOptions(input: PAdESBaselineSignOptions): PAdESBaselineSignOptions {
  const value = readPlainDataProperties(
    input,
    ["profile", "field", "contentsCapacity", "allowExperimentalAlgorithms", "timestamp"],
    "PAdES signing options",
  );
  if (value.profile !== "B-B" && value.profile !== "B-T") {
    throw new TypeError("PAdES signing profile must be B-B or B-T.");
  }
  const capacity = value.contentsCapacity;
  if (
    capacity !== undefined &&
    (!Number.isSafeInteger(capacity) ||
      (capacity as number) < 1 ||
      (capacity as number) > SECURITY_LIMITS.maxPdfContentsBytes)
  ) {
    throw new RangeError("PAdES Contents capacity must be a positive value within the package hard ceiling.");
  }
  if (
    value.allowExperimentalAlgorithms !== undefined &&
    typeof value.allowExperimentalAlgorithms !== "boolean"
  ) {
    throw new TypeError("allowExperimentalAlgorithms must be a boolean.");
  }
  const field = createPdfSignatureFieldOptions(value.field as PAdESBaselineSignOptions["field"]);
  const timestamp = value.timestamp === undefined
    ? undefined
    : snapshotTimestampOptions(value.timestamp as PAdESTimestampOptions);
  return Object.freeze({
    profile: value.profile,
    field,
    ...(capacity === undefined ? {} : { contentsCapacity: capacity as number }),
    ...(value.allowExperimentalAlgorithms === undefined
      ? {}
      : { allowExperimentalAlgorithms: value.allowExperimentalAlgorithms as boolean }),
    ...(timestamp === undefined ? {} : { timestamp }),
  });
}

function snapshotTimestampOptions(input: PAdESTimestampOptions): PAdESTimestampOptions {
  const value = readPlainDataProperties(
    input,
    ["tsaProvider", "signatureProviders", "trustProvider", "trustAnchors", "intermediates", "policyOid", "nonce", "timeoutMs", "maxAttempts"],
    "PAdES timestamp options",
  );
  if (typeof value.tsaProvider !== "object" || value.tsaProvider === null || typeof value.trustProvider !== "object" || value.trustProvider === null) {
    throw new TypeError("PAdES B-T options require valid TSA and trust providers.");
  }
  const timestamp = readStableDataProperty(value.tsaProvider, "timestamp", "TsaProvider.timestamp");
  const validate = readStableDataProperty(value.trustProvider, "validate", "TrustProvider.validate");
  if (typeof timestamp !== "function" || typeof validate !== "function") {
    throw new TypeError("PAdES B-T options require callable TSA and trust provider methods.");
  }
  const signatureProviders = readDenseDataArray(value.signatureProviders, "PAdES B-T signatureProviders", SECURITY_LIMITS.maxCollectionItems, true)!;
  const trustAnchors = readDenseDataArray(value.trustAnchors, "PAdES B-T trustAnchors", SECURITY_LIMITS.maxCollectionItems, true)!;
  const intermediates = readDenseDataArray(value.intermediates, "PAdES B-T intermediates", SECURITY_LIMITS.maxCollectionItems, false);
  const copyCertificates = (values: readonly unknown[], label: string): readonly Uint8Array[] => Object.freeze(values.map((item: unknown) => {
    if (!(item instanceof Uint8Array) || item.length === 0 || item.length > 1024 * 1024) {
      throw new RangeError(label + " must contain non-empty certificates within 1 MiB.");
    }
    return new Uint8Array(item);
  }));
  const timeoutMs = value.timeoutMs;
  const maxAttempts = value.maxAttempts ?? 1;
  if (!Number.isSafeInteger(timeoutMs) || (timeoutMs as number) < 100 || (timeoutMs as number) > SECURITY_LIMITS.maxTsaTimeoutMs || !Number.isSafeInteger(maxAttempts) || (maxAttempts as number) < 1 || (maxAttempts as number) > 3) {
    throw new RangeError("PAdES B-T timeout and retry settings exceed supported bounds.");
  }
  if (value.policyOid !== undefined && (typeof value.policyOid !== "string" || value.policyOid.length > 256 || !isValidObjectIdentifier(value.policyOid))) {
    throw new TypeError("TSA policy OID must be a bounded dotted-decimal object identifier.");
  }
  if (value.nonce !== undefined && (!(value.nonce instanceof Uint8Array) || value.nonce.length === 0 || value.nonce.length > 32)) {
    throw new RangeError("Caller-supplied TSA nonce must contain between 1 and 32 bytes.");
  }
  const providers = Object.freeze(signatureProviders.map((candidate: unknown) => {
    if (typeof candidate !== "object" || candidate === null) {
      throw new TypeError("TSA signature provider has an invalid contract.");
    }
    const id = readStableDataProperty(candidate, "id", "TSA SignatureProvider.id");
    const algorithm = readSignatureProviderAlgorithm(candidate, "TSA SignatureProvider.algorithm");
    const sign = readBoundMethod<SignatureProvider["sign"]>(candidate, "sign", "TSA SignatureProvider.sign");
    const verify = readBoundMethod<SignatureProvider["verify"]>(candidate, "verify", "TSA SignatureProvider.verify");
    if (typeof id !== "string" || id.trim().length === 0 || id.length > 256 || typeof algorithm !== "object" || algorithm === null) {
      throw new TypeError("TSA signature provider has an invalid contract.");
    }
    const identifier = readPlainDataProperties(algorithm, ["oid", "parameters"], "TSA SignatureProvider AlgorithmIdentifier");
    if (typeof identifier.oid !== "string" || (identifier.parameters !== undefined && !(identifier.parameters instanceof Uint8Array))) {
      throw new TypeError("TSA SignatureProvider AlgorithmIdentifier is malformed.");
    }
    return Object.freeze({
      id,
      algorithm: copyAlgorithmIdentifier({ oid: identifier.oid, ...(identifier.parameters === undefined ? {} : { parameters: new Uint8Array(identifier.parameters as Uint8Array) }) }),
      sign,
      verify,
    });
  }));
  const tsaProvider: PAdESTimestampOptions["tsaProvider"] = Object.freeze({
    timestamp: (timestamp as PAdESTimestampOptions["tsaProvider"]["timestamp"]).bind(value.tsaProvider),
  });
  const trustProvider: NonNullable<PAdESTimestampOptions["trustProvider"]> = Object.freeze({
    validate: (validate as NonNullable<PAdESTimestampOptions["trustProvider"]>["validate"]).bind(value.trustProvider),
  });
  return Object.freeze({
    tsaProvider,
    signatureProviders: providers,
    trustProvider,
    trustAnchors: copyCertificates(trustAnchors, "Trust anchors"),
    ...(intermediates === undefined ? {} : { intermediates: copyCertificates(intermediates, "Intermediates") }),
    ...(value.policyOid === undefined ? {} : { policyOid: value.policyOid as string }),
    ...(value.nonce === undefined ? {} : { nonce: new Uint8Array(value.nonce as Uint8Array) }),
    timeoutMs: timeoutMs as number,
    maxAttempts: maxAttempts as number,
  });
}
function snapshotVerifyOptions(input: PAdESVerifyOptions): PAdESVerifyOptions {
  const value = readPlainDataProperties(
    input,
    [
      "trustProvider",
      "trustAnchors",
      "intermediates",
      "validationTime",
      "signatureProviders",
      "additionalPermittedAlgorithms",
      "allowExperimentalAlgorithms",
      "timestampSignatureProviders",
      "timestampTrustProvider",
      "timestampTrustAnchors",
      "ed25519FieldName",
      "mlDsa65FieldName",
      "timestampIntermediates",
    ],
    "PAdES verification options",
  );
  const copyCertificateList = (
    candidate: unknown,
    label: string,
    required: boolean,
  ): readonly Uint8Array[] | undefined => {
    const values = readDenseDataArray(
      candidate,
      label,
      SECURITY_LIMITS.maxCollectionItems,
      required,
    );
    if (values === undefined) return undefined;
    return Object.freeze(values.map((item: unknown) => {
      if (
        !(item instanceof Uint8Array) ||
        item.length === 0 ||
        item.length > 1024 * 1024
      ) {
        throw new RangeError(label + " entries must be non-empty certificate bytes within 1 MiB.");
      }
      return new Uint8Array(item);
    }));
  };
  const copyProviders = (
    candidate: unknown,
    label: string,
  ): readonly SignatureProvider[] | undefined => {
    if (candidate === undefined) return undefined;
    const values = readDenseDataArray(candidate, label, SECURITY_LIMITS.maxCollectionItems, false);
    if (values === undefined) return undefined;
    return Object.freeze(values.map((provider: unknown) => {
      if (typeof provider !== "object" || provider === null) {
        throw new TypeError(label + " contains an invalid SignatureProvider.");
      }
      const id = readStableDataProperty(provider, "id", label + ".id");
      const algorithm = readSignatureProviderAlgorithm(provider, label + ".algorithm");
      const sign = readBoundMethod<SignatureProvider["sign"]>(provider, "sign", label + ".sign");
      const verify = readBoundMethod<SignatureProvider["verify"]>(provider, "verify", label + ".verify");
      if (typeof id !== "string" || id.trim().length === 0 || id.length > 256 || typeof algorithm !== "object" || algorithm === null) {
        throw new TypeError(label + " contains an invalid SignatureProvider.");
      }
      const identifier = readPlainDataProperties(algorithm, ["oid", "parameters"], label + " AlgorithmIdentifier");
      if (typeof identifier.oid !== "string" || (identifier.parameters !== undefined && !(identifier.parameters instanceof Uint8Array))) {
        throw new TypeError(label + " contains a malformed AlgorithmIdentifier.");
      }
      return Object.freeze({
        id,
        algorithm: copyAlgorithmIdentifier({ oid: identifier.oid, ...(identifier.parameters === undefined ? {} : { parameters: new Uint8Array(identifier.parameters as Uint8Array) }) }),
        sign,
        verify,
      });
    }));
  };
  const copyTrustProvider = (
    candidate: unknown,
    label: string,
  ): PAdESVerifyOptions["trustProvider"] => {
    if (candidate === undefined) return undefined;
    if (typeof candidate !== "object" || candidate === null) {
      throw new TypeError(label + " must implement TrustProvider.validate.");
    }
    const validate = readBoundMethod<NonNullable<PAdESVerifyOptions["trustProvider"]>["validate"]>(candidate, "validate", label + ".validate");
    return Object.freeze({ validate });
  };
  const validationTime = value.validationTime;
  if (
    validationTime !== undefined &&
    (!(validationTime instanceof Date) ||
      !Number.isFinite(validationTime.getTime()))
  ) {
    throw new TypeError("PAdES validationTime must be a valid Date.");
  }
  if (
    value.allowExperimentalAlgorithms !== undefined &&
    typeof value.allowExperimentalAlgorithms !== "boolean"
  ) {
    throw new TypeError("allowExperimentalAlgorithms must be a boolean.");
  }
  const additional = readDenseDataArray(
    value.additionalPermittedAlgorithms,
    "additionalPermittedAlgorithms",
    256,
    false,
  );

  return Object.freeze({
    ...(value.trustProvider === undefined
      ? {}
      : { trustProvider: copyTrustProvider(value.trustProvider, "trustProvider") }),
    ...(value.trustAnchors === undefined
      ? {}
      : { trustAnchors: copyCertificateList(value.trustAnchors, "trustAnchors", false)! }),
    ...(value.intermediates === undefined
      ? {}
      : { intermediates: copyCertificateList(value.intermediates, "intermediates", false)! }),
    ...(validationTime === undefined
      ? {}
      : { validationTime: new Date((validationTime as Date).getTime()) }),
    ...(value.signatureProviders === undefined
      ? {}
      : { signatureProviders: copyProviders(value.signatureProviders, "signatureProviders")! }),
    ...(additional === undefined
      ? {}
      : {
          additionalPermittedAlgorithms: Object.freeze(
            additional.map((item: unknown) => {
              const identifier = readPlainDataProperties(
                item,
                ["oid", "parameters"],
                "Additional AlgorithmIdentifier",
              );
              if (
                typeof identifier.oid !== "string" ||
                (identifier.parameters !== undefined &&
                  !(identifier.parameters instanceof Uint8Array))
              ) {
                throw new TypeError("Additional AlgorithmIdentifier is malformed.");
              }
              return copyIdentifier({
                oid: identifier.oid,
                ...(identifier.parameters === undefined
                  ? {}
                  : { parameters: new Uint8Array(identifier.parameters as Uint8Array) }),
              });
            }),
          ),
        }),
    ...(value.allowExperimentalAlgorithms === undefined
      ? {}
      : { allowExperimentalAlgorithms: value.allowExperimentalAlgorithms as boolean }),
    ...(value.timestampSignatureProviders === undefined
      ? {}
      : {
          timestampSignatureProviders: copyProviders(
            value.timestampSignatureProviders,
            "timestampSignatureProviders",
          )!,
        }),
    ...(value.timestampTrustProvider === undefined
      ? {}
      : {
          timestampTrustProvider: copyTrustProvider(
            value.timestampTrustProvider,
            "timestampTrustProvider",
          )!,
        }),
    ...(value.timestampTrustAnchors === undefined
      ? {}
      : {
          timestampTrustAnchors: copyCertificateList(
            value.timestampTrustAnchors,
            "timestampTrustAnchors",
            false,
          )!,
        }),
    ...(value.timestampIntermediates === undefined
      ? {}
      : {
          timestampIntermediates: copyCertificateList(
            value.timestampIntermediates,
            "timestampIntermediates",
            false,
          )!,
        }),
  });
}

function snapshotSigner(input: PAdESSigner): PAdESSigner {
  const value = readPlainDataProperties(
    input,
    ["certificate", "provider", "keyReference", "keyProvider"],
    "PAdES signer",
  );
  const certificate = value.certificate;
  const providerValue = value.provider;
  const keyProviderValue = value.keyProvider;
  if (typeof providerValue !== "object" || providerValue === null) {
    throw new TypeError("PAdES signer requires a SignatureProvider object.");
  }
  if (typeof keyProviderValue !== "object" || keyProviderValue === null) {
    throw new TypeError("PAdES signer requires a KeyProvider object.");
  }
  const providerId = readStableDataProperty(providerValue, "id", "SignatureProvider.id");
  const algorithmValue = readSignatureProviderAlgorithm(providerValue, "SignatureProvider.algorithm");
  if (typeof algorithmValue !== "object" || algorithmValue === null) {
    throw new TypeError("SignatureProvider.algorithm must be an AlgorithmIdentifier object.");
  }
  const algorithmRecord = readPlainDataProperties(algorithmValue, ["oid", "parameters"], "SignatureProvider AlgorithmIdentifier");
  if (typeof algorithmRecord.oid !== "string" || (algorithmRecord.parameters !== undefined && !(algorithmRecord.parameters instanceof Uint8Array))) {
    throw new TypeError("SignatureProvider AlgorithmIdentifier is malformed.");
  }
  const providerAlgorithm = copyAlgorithmIdentifier({
    oid: algorithmRecord.oid,
    ...(algorithmRecord.parameters === undefined ? {} : { parameters: new Uint8Array(algorithmRecord.parameters as Uint8Array) }),
  });
  if (typeof providerId !== "string" || providerId.trim().length === 0 || providerId.length > 256 || UNSAFE_CONTROL_CHARACTERS.test(providerId)) {
    throw new TypeError("SignatureProvider.id must be a bounded non-empty string.");
  }
  const sign = readBoundMethod<SignatureProvider["sign"]>(providerValue, "sign", "SignatureProvider.sign");
  const verify = readBoundMethod<SignatureProvider["verify"]>(providerValue, "verify", "SignatureProvider.verify");
  const getPublicKey = readBoundMethod<PAdESSigner["keyProvider"]["getPublicKey"]>(keyProviderValue, "getPublicKey", "KeyProvider.getPublicKey");
  const withPrivateKey = readBoundMethod<PAdESSigner["keyProvider"]["withPrivateKey"]>(keyProviderValue, "withPrivateKey", "KeyProvider.withPrivateKey");
  const keyReferenceValue = readPlainDataProperties(value.keyReference, ["id", "keyId"], "Signing key reference");
  if (
    !(certificate instanceof Uint8Array) || certificate.length === 0 || certificate.length > 1024 * 1024 ||
    typeof keyReferenceValue.id !== "string" || keyReferenceValue.id.length === 0 || keyReferenceValue.id.length > 256 || UNSAFE_CONTROL_CHARACTERS.test(keyReferenceValue.id) ||
    typeof keyReferenceValue.keyId !== "string" || keyReferenceValue.keyId.length === 0 || keyReferenceValue.keyId.length > 128 || UNSAFE_CONTROL_CHARACTERS.test(keyReferenceValue.keyId)
  ) {
    throw new TypeError("PAdES signer contains invalid or oversized certificate or key-reference inputs.");
  }
  const safeProvider: SignatureProvider = Object.freeze({
    id: providerId,
    algorithm: providerAlgorithm,
    async sign(message: Uint8Array, reference: PAdESSigner["keyReference"]): Promise<Uint8Array> {
      if (!(message instanceof Uint8Array) || message.length > SECURITY_LIMITS.maxAsn1Bytes) {
        throw new RangeError("SignatureProvider message exceeds the package ASN.1 byte ceiling.");
      }
      const result = await sign(new Uint8Array(message), reference);
      if (!(result instanceof Uint8Array) || result.length === 0 || result.length > SECURITY_LIMITS.maxPdfContentsBytes) {
        throw new RangeError("SignatureProvider returned invalid or oversized signature bytes.");
      }
      return new Uint8Array(result);
    },
    async verify(message: Uint8Array, signature: Uint8Array, publicKey: Uint8Array): Promise<boolean> {
      if (!(message instanceof Uint8Array) || message.length > SECURITY_LIMITS.maxAsn1Bytes ||
          !(signature instanceof Uint8Array) || signature.length === 0 || signature.length > SECURITY_LIMITS.maxPdfContentsBytes ||
          !(publicKey instanceof Uint8Array) || publicKey.length === 0 || publicKey.length > SECURITY_LIMITS.maxAsn1Bytes) {
        throw new RangeError("SignatureProvider verification inputs exceed package size limits.");
      }
      const result = await verify(new Uint8Array(message), new Uint8Array(signature), new Uint8Array(publicKey));
      if (typeof result !== "boolean") {
        throw new TypeError("SignatureProvider.verify must return a boolean.");
      }
      return result;
    },
  });
  const safeKeyProvider: PAdESSigner["keyProvider"] = Object.freeze({
    async getPublicKey(reference: PAdESSigner["keyReference"]): Promise<Uint8Array> {
      const result = await getPublicKey(reference);
      if (!(result instanceof Uint8Array) || result.length === 0 || result.length > SECURITY_LIMITS.maxAsn1Bytes) {
        throw new RangeError("KeyProvider returned invalid or oversized public-key bytes.");
      }
      return new Uint8Array(result);
    },
    async withPrivateKey<T>(
      reference: PAdESSigner["keyReference"],
      use: (privateKey: Uint8Array) => Promise<T>,
    ): Promise<T> {
      if (typeof use !== "function") {
        throw new TypeError("KeyProvider private-key callback must be a function.");
      }
      return withPrivateKey(reference, async (privateKey: Uint8Array): Promise<T> => {
        if (!(privateKey instanceof Uint8Array) || privateKey.length === 0 || privateKey.length > SECURITY_LIMITS.maxAsn1Bytes) {
          throw new RangeError("KeyProvider returned invalid or oversized private-key bytes.");
        }
        const temporary = new Uint8Array(privateKey);
        try {
          return await use(temporary);
        } finally {
          temporary.fill(0);
        }
      });
    },
  });
  return Object.freeze({
    certificate: new Uint8Array(certificate),
    provider: safeProvider,
    keyProvider: safeKeyProvider,
    keyReference: Object.freeze({
      id: keyReferenceValue.id,
      keyId: keyReferenceValue.keyId,
    }),
  });
}
function assertPdfDocument(document: unknown): asserts document is Uint8Array {
  if (!(document instanceof Uint8Array) || document.length === 0) {
    throw new TypeError("PDF document must be a non-empty Uint8Array.");
  }
  if (document.length > SECURITY_LIMITS.maxPdfDocumentBytes) {
    throw new RangeError("PDF document exceeds the package hard document byte ceiling.");
  }
}

function errorMessage(error: unknown): string {
  return error instanceof Error
    ? error.message
    : "Unknown provider or parsing error.";
}
/** Enforce a hard transport timeout while propagating an AbortSignal to the TSA adapter. */
async function requestTsaWithTimeout(
  provider: PAdESTimestampOptions["tsaProvider"],
  requestDer: Uint8Array,
  timeoutMs: number,
): Promise<Uint8Array> {
  const controller = new AbortController();
  let timeoutHandle: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>(
    (
      _resolve: (value: never | PromiseLike<never>) => void,
      reject: (reason: unknown) => void,
    ) => {
      timeoutHandle = setTimeout(() => {
        controller.abort();
        reject(
          new Error(
            "RFC 3161 TSA request timed out after " +
              timeoutMs +
              " milliseconds.",
          ),
        );
      }, timeoutMs);
    },
  );
  try {
    const response = await Promise.race([
      Promise.resolve().then(() =>
        provider.timestamp(new Uint8Array(requestDer), {
          timeoutMs,
          signal: controller.signal,
        }),
      ),
      timeout,
    ]);
    if (!(response instanceof Uint8Array) || response.length === 0) {
      throw new TypeError(
        "RFC 3161 TSA transport must return non-empty DER bytes.",
      );
    }
    return new Uint8Array(response);
  } finally {
    if (timeoutHandle !== undefined) clearTimeout(timeoutHandle);
  }
}

/**
 * @internal Construct the narrowly scoped baseline service used by the
 * Ed25519 + ML-DSA-65 serial-signature workflow. ML-DSA-65 is enabled only
 * for B-B/B-T here; the public default service retains its default policy.
 */
export function createHybridPAdESBaselineService(
  pdf: PdfBackend,
  certificates: CertificateProvider,
  options: PAdESHybridBaselineServiceOptions = {},
): PAdESBaselineService {
  const safeOptions = snapshotBaselineServiceOptions(options);
  const algorithmIdentifiers = new AlgorithmIdentifierRegistry(
    MAJIK_ALGORITHM_MAPPINGS.map((mapping) =>
      mapping.keyId === KeyId.ML_DSA_65
        ? { ...mapping, permittedProfiles: HYBRID_COMPONENT_PROFILES }
        : mapping,
    ),
  );
  return new PAdESBaselineService(pdf, certificates, {
    codec: safeOptions.codec,
    now: safeOptions.now,
    [ALGORITHM_REGISTRY_OVERRIDE]: algorithmIdentifiers,
  });
}


// Freeze the service implementation surface to prevent prototype-level method replacement.
Object.freeze(PAdESBaselineService.prototype);
Object.freeze(PAdESBaselineService);
