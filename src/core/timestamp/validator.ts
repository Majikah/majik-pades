import { createHash } from "node:crypto";
import type { Asn1Codec } from "../asn1/codec.js";
import { DEFAULT_ASN1_LIMITS } from "../asn1/limits.js";
import { strictAsn1Codec } from "../asn1/strict-codec.js";
import type { Asn1Value } from "../asn1/types.js";
import type { CertificateProvider } from "../certificate/certificate-provider.js";
import type { CertificateMetadata } from "../certificate/types.js";
import type { TrustProvider, TrustValidationResult } from "../certificate/trust-provider.js";
import { algorithmIdentifierMatches, type AlgorithmIdentifier } from "../crypto/algorithm-identifiers.js";
import { DIGEST_ALGORITHM_REGISTRY } from "../crypto/digest-registry.js";
import type { SignatureProvider } from "../crypto/signer-provider.js";
import { decodeCmsSignedData } from "../cms/codec.js";
import { encodeSignedAttributesForSignature } from "../cms/attributes.js";
import {
  decodeObjectIdentifier,
  expectConstructed,
  expectPrimitive,
  UNIVERSAL,
} from "../cms/asn1-helpers.js";
import { CMS_OIDS, type CmsAttribute, type CmsSignerInfo } from "../cms/types.js";
import type { PAdESDiagnostic, VerificationStatus } from "../validation/types.js";
import {
  parseTimeStampInfo,
  RFC3161_OIDS,
  validateTimeStampMessageImprint,
} from "./rfc3161.js";
import type { TimeStampInfo, TimeStampRequest } from "./rfc3161.js";

const OID_SHA1 = "1.3.14.3.2.26";

/** Dependencies required to verify a TSA-signed RFC 3161 token. */
export interface TimeStampTokenValidationOptions {
  readonly signatureProviders: readonly SignatureProvider[];
  readonly certificateProvider: CertificateProvider;
  readonly trustProvider?: TrustProvider;
  readonly trustAnchors?: readonly Uint8Array[];
  readonly intermediates?: readonly Uint8Array[];
  readonly expectedRequest?: TimeStampRequest;
  /** When supplied, the messageImprint is checked against these exact bytes rather than SignerInfo.signature. */
  readonly messageImprintTarget?: Uint8Array;
  /** OCSP/CRL evidence forwarded to the explicit TSA trust provider. */
  readonly revocationEvidence?: readonly Uint8Array[];
  readonly codec?: Asn1Codec;
}

/** Machine-readable result of verifying one RFC 3161 token. */
export interface TimeStampTokenValidationResult {
  readonly status: VerificationStatus;
  readonly generationTime?: Date;
  readonly policyOid?: string;
  readonly tsaCertificate?: Uint8Array;
  /** Ordered TSA path returned by the explicit TrustProvider. */
  readonly certificateChain?: readonly Uint8Array[];
  /** Certificates carried inside the TimeStampToken CMS SignedData. */
  readonly embeddedCertificates?: readonly Uint8Array[];
  readonly revocationStatus?: TrustValidationResult["revocationStatus"];
  readonly diagnostics: readonly PAdESDiagnostic[];
}

interface CertificateHashIssuerSerial {
  readonly issuerNames: readonly Uint8Array[];
  readonly serialNumber: Uint8Array;
}

interface CertificateHashReference {
  readonly digestAlgorithm: string;
  readonly hash: Uint8Array;
  readonly issuerSerial?: CertificateHashIssuerSerial;
}

function diagnostic(
  code: string,
  message: string,
  severity: "info" | "warning" | "error" = "error",
): PAdESDiagnostic {
  return Object.freeze({ code, message, severity });
}

function createDigest(oid: string, bytes: Uint8Array): Uint8Array {
  const descriptor = DIGEST_ALGORITHM_REGISTRY.get(oid);
  if (!descriptor) throw new TypeError("Unsupported RFC 3161 digest OID: " + oid);
  const name = descriptor.name.toLowerCase().replace("-", "");
  return new Uint8Array(createHash(name).update(bytes).digest());
}

function digestBytes(oid: string, bytes: Uint8Array): Uint8Array {
  if (oid === OID_SHA1) {
    return new Uint8Array(createHash("sha1").update(bytes).digest());
  }
  return createDigest(oid, bytes);
}

function parametersAreAbsentOrNull(value: Asn1Value | undefined): boolean {
  if (value === undefined) return true;
  return value.tagClass === 0 &&
    value.tagNumber === UNIVERSAL.null &&
    !value.constructed &&
    value.value instanceof Uint8Array &&
    value.value.length === 0;
}

function readAttribute(
  attributes: readonly CmsAttribute[],
  oid: string,
  description: string,
  required = true,
): CmsAttribute | undefined {
  const matches = attributes.filter((item) => item.oid === oid);
  if (matches.length > 1 || (required && matches.length !== 1)) {
    throw new TypeError(description + " must appear exactly once.");
  }
  return matches[0];
}

function readContentType(attributes: readonly CmsAttribute[]): string {
  const attribute = readAttribute(
    attributes,
    CMS_OIDS.attributeContentType,
    "TSA CMS contentType attribute",
  )!;
  if (attribute.values.length !== 1) {
    throw new TypeError("TSA CMS contentType attribute must have exactly one value.");
  }
  return decodeObjectIdentifier(expectPrimitive(
    attribute.values[0]!,
    0,
    UNIVERSAL.objectIdentifier,
    "TSA CMS contentType OBJECT IDENTIFIER",
  ));
}

function readMessageDigest(attributes: readonly CmsAttribute[]): Uint8Array {
  const attribute = readAttribute(
    attributes,
    CMS_OIDS.attributeMessageDigest,
    "TSA CMS messageDigest attribute",
  )!;
  if (attribute.values.length !== 1) {
    throw new TypeError("TSA CMS messageDigest attribute must have exactly one value.");
  }
  return new Uint8Array(expectPrimitive(
    attribute.values[0]!,
    0,
    UNIVERSAL.octetString,
    "TSA CMS messageDigest OCTET STRING",
  ));
}

function readIssuerSerial(
  value: Asn1Value,
  codec: Asn1Codec,
): CertificateHashIssuerSerial {
  const fields = expectConstructed(
    value,
    0,
    UNIVERSAL.sequence,
    "ESSCertID IssuerSerial SEQUENCE",
  );
  if (fields.length !== 2) {
    throw new TypeError("ESSCertID IssuerSerial must contain GeneralNames and a serial number.");
  }
  const generalNames = expectConstructed(
    fields[0]!,
    0,
    UNIVERSAL.sequence,
    "ESSCertID issuer GeneralNames SEQUENCE",
  );
  if (generalNames.length === 0) {
    throw new TypeError("ESSCertID issuer GeneralNames cannot be empty.");
  }
  const issuerNames = generalNames.map((name) => {
    const directoryName = expectConstructed(
      name,
      2,
      4,
      "ESSCertID issuer directoryName GeneralName",
    );
    if (directoryName.length !== 1) {
      throw new TypeError("ESSCertID issuer directoryName must contain exactly one Name.");
    }
    return codec.encodeDer(directoryName[0]!);
  });
  const encodedSerial = expectPrimitive(
    fields[1]!,
    0,
    UNIVERSAL.integer,
    "ESSCertID issuer serialNumber INTEGER",
  );
  if (encodedSerial.length === 0 || (encodedSerial[0]! & 0x80) !== 0) {
    throw new TypeError("ESSCertID issuer serialNumber must be a positive INTEGER.");
  }
  const serialNumber = normalizeSerial(encodedSerial);
  if (serialNumber.length > 20 || serialNumber.every((octet) => octet === 0)) {
    throw new TypeError("ESSCertID issuer serialNumber is zero or exceeds 20 octets.");
  }
  return Object.freeze({
    issuerNames: Object.freeze(issuerNames),
    serialNumber,
  });
}

function readCertificateHashReferences(
  attributes: readonly CmsAttribute[],
  codec: Asn1Codec,
): readonly CertificateHashReference[] {
  const references: CertificateHashReference[] = [];
  const legacy = readAttribute(
    attributes,
    RFC3161_OIDS.signingCertificate,
    "TSA SigningCertificate attribute",
    false,
  );
  const modern = readAttribute(
    attributes,
    RFC3161_OIDS.signingCertificateV2,
    "TSA SigningCertificateV2 attribute",
    false,
  );
  if (!legacy && !modern) {
    throw new TypeError("TSA SignerInfo must identify its certificate with SigningCertificate or SigningCertificateV2.");
  }

  if (legacy) {
    if (legacy.values.length !== 1) {
      throw new TypeError("TSA SigningCertificate must contain exactly one attribute value.");
    }
    const signingCertificate = expectConstructed(
      legacy.values[0]!,
      0,
      UNIVERSAL.sequence,
      "TSA SigningCertificate SEQUENCE",
    );
    if (signingCertificate.length < 1) {
      throw new TypeError("TSA SigningCertificate has no certs sequence.");
    }
    const certificates = expectConstructed(
      signingCertificate[0]!,
      0,
      UNIVERSAL.sequence,
      "TSA SigningCertificate certs SEQUENCE",
    );
    if (certificates.length < 1) {
      throw new TypeError("TSA SigningCertificate has no ESSCertID.");
    }
    const certId = expectConstructed(
      certificates[0]!,
      0,
      UNIVERSAL.sequence,
      "TSA ESSCertID SEQUENCE",
    );
    if (certId.length < 1 || certId.length > 2) {
      throw new TypeError("TSA ESSCertID has an invalid field count.");
    }
    const hash = new Uint8Array(expectPrimitive(
      certId[0]!,
      0,
      UNIVERSAL.octetString,
      "TSA ESSCertID certHash OCTET STRING",
    ));
    if (hash.length !== 20) {
      throw new TypeError("TSA ESSCertID SHA-1 certHash must contain 20 octets.");
    }
    const issuerSerial = certId[1] === undefined
      ? undefined
      : readIssuerSerial(certId[1]!, codec);
    references.push(Object.freeze({
      digestAlgorithm: OID_SHA1,
      hash,
      ...(issuerSerial === undefined ? {} : { issuerSerial }),
    }));
  }

  if (modern) {
    if (modern.values.length !== 1) {
      throw new TypeError("TSA SigningCertificateV2 must contain exactly one attribute value.");
    }
    const signingCertificate = expectConstructed(
      modern.values[0]!,
      0,
      UNIVERSAL.sequence,
      "TSA SigningCertificateV2 SEQUENCE",
    );
    if (signingCertificate.length < 1) {
      throw new TypeError("TSA SigningCertificateV2 has no certs sequence.");
    }
    const certificates = expectConstructed(
      signingCertificate[0]!,
      0,
      UNIVERSAL.sequence,
      "TSA SigningCertificateV2 certs SEQUENCE",
    );
    if (certificates.length < 1) {
      throw new TypeError("TSA SigningCertificateV2 has no ESSCertIDv2.");
    }
    const certId = expectConstructed(
      certificates[0]!,
      0,
      UNIVERSAL.sequence,
      "TSA ESSCertIDv2 SEQUENCE",
    );
    if (certId.length < 1 || certId.length > 3) {
      throw new TypeError("TSA ESSCertIDv2 has an invalid field count.");
    }
    let index = 0;
    let digestAlgorithm = DIGEST_ALGORITHM_REGISTRY.require(CMS_OIDS.digestSha256).oid;
    if (certId[0]?.tagClass === 0 && certId[0]?.tagNumber === UNIVERSAL.sequence) {
      const algorithm = expectConstructed(
        certId[index]!,
        0,
        UNIVERSAL.sequence,
        "TSA ESSCertIDv2 hash AlgorithmIdentifier",
      );
      if (algorithm.length < 1 || algorithm.length > 2) {
        throw new TypeError("TSA ESSCertIDv2 hash AlgorithmIdentifier is malformed.");
      }
      digestAlgorithm = decodeObjectIdentifier(expectPrimitive(
        algorithm[0]!,
        0,
        UNIVERSAL.objectIdentifier,
        "TSA ESSCertIDv2 hash algorithm OID",
      ));
      if (digestAlgorithm === DIGEST_ALGORITHM_REGISTRY.require(CMS_OIDS.digestSha256).oid) {
        throw new TypeError("DER ESSCertIDv2 must omit its DEFAULT SHA-256 hashAlgorithm.");
      }
      if (!parametersAreAbsentOrNull(algorithm[1])) {
        throw new TypeError("TSA ESSCertIDv2 hash parameters must be absent or NULL.");
      }
      index += 1;
    }
    if (digestAlgorithm !== OID_SHA1) {
      DIGEST_ALGORITHM_REGISTRY.require(digestAlgorithm);
    }
    const hash = new Uint8Array(expectPrimitive(
      certId[index]!,
      0,
      UNIVERSAL.octetString,
      "TSA ESSCertIDv2 certHash OCTET STRING",
    ));
    const expectedLength = digestAlgorithm === OID_SHA1
      ? 20
      : DIGEST_ALGORITHM_REGISTRY.require(digestAlgorithm).outputLength;
    if (hash.length !== expectedLength) {
      throw new TypeError("TSA ESSCertIDv2 certHash length does not match its hash algorithm.");
    }
    if (certId.length !== index + 1 && certId.length !== index + 2) {
      throw new TypeError("TSA ESSCertIDv2 has unexpected fields after certHash.");
    }
    const issuerSerial = certId[index + 1] === undefined
      ? undefined
      : readIssuerSerial(certId[index + 1]!, codec);
    references.push(Object.freeze({
      digestAlgorithm,
      hash,
      ...(issuerSerial === undefined ? {} : { issuerSerial }),
    }));
  }
  return Object.freeze(references);
}

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) {
    difference |= left[index]! ^ right[index]!;
  }
  return difference === 0;
}

function normalizeSerial(value: Uint8Array): Uint8Array {
  let offset = 0;
  while (offset < value.length - 1 && value[offset] === 0) offset += 1;
  return new Uint8Array(value.subarray(offset));
}

function certificateIdentifierMatches(
  signerIdentifier: CmsSignerInfo["signerIdentifier"],
  metadata: CertificateMetadata,
  codec: Asn1Codec,
): boolean {
  if (signerIdentifier.kind === "subject-key-identifier") {
    return metadata.subjectKeyIdentifier !== undefined &&
      equalBytes(signerIdentifier.subjectKeyIdentifier, metadata.subjectKeyIdentifier);
  }
  if (!metadata.issuerNameDer) return false;
  const issuer = codec.decodeDer(metadata.issuerNameDer, DEFAULT_ASN1_LIMITS);
  return equalBytes(codec.encodeDer(issuer), codec.encodeDer(signerIdentifier.issuer)) &&
    equalBytes(normalizeSerial(signerIdentifier.serialNumber), metadata.serialNumber);
}

async function findTsaCertificate(
  signedDataCertificates: readonly Asn1Value[],
  references: readonly CertificateHashReference[],
  certificateProvider: CertificateProvider,
  codec: Asn1Codec,
): Promise<{ readonly der: Uint8Array; readonly metadata: CertificateMetadata } | undefined> {
  const matches: { readonly der: Uint8Array; readonly metadata: CertificateMetadata }[] = [];
  for (const value of signedDataCertificates) {
    if (value.tagClass !== 0 || value.tagNumber !== UNIVERSAL.sequence || !value.constructed) {
      continue;
    }
    const der = codec.encodeDer(value);
    const allHashesMatch = references.every((reference) =>
      equalBytes(digestBytes(reference.digestAlgorithm, der), reference.hash),
    );
    if (!allHashesMatch) continue;
    const metadata = await certificateProvider.inspect(der);
    const issuerSerialMatches = references.every((reference) =>
      reference.issuerSerial === undefined ||
      (equalBytes(reference.issuerSerial.serialNumber, metadata.serialNumber) &&
        metadata.issuerNameDer !== undefined &&
        reference.issuerSerial.issuerNames.some((issuerName) =>
          equalBytes(issuerName, metadata.issuerNameDer!),
        )),
    );
    if (!issuerSerialMatches) continue;
    matches.push({ der, metadata });
  }
  return matches.length === 1 ? matches[0] : undefined;
}

function validateTsaName(
  tsaName: Asn1Value | undefined,
  metadata: CertificateMetadata,
  codec: Asn1Codec,
): void {
  if (tsaName === undefined) return;
  if (tsaName.tagClass !== 2 || tsaName.tagNumber !== 4 ||
      !tsaName.constructed || !Array.isArray(tsaName.value) ||
      tsaName.value.length !== 1 || !metadata.subjectNameDer) {
    throw new TypeError("RFC 3161 tsa GeneralName must be a directoryName matching the TSA certificate subject.");
  }
  const subject = codec.decodeDer(metadata.subjectNameDer, DEFAULT_ASN1_LIMITS);
  if (!equalBytes(codec.encodeDer(subject), codec.encodeDer(tsaName.value[0]!))) {
    throw new TypeError("RFC 3161 tsa directoryName does not match the TSA certificate subject.");
  }
}

function toAlgorithmIdentifier(
  oid: string,
  parameters: Asn1Value | undefined,
  codec: Asn1Codec,
): AlgorithmIdentifier {
  return Object.freeze({
    oid,
    ...(parameters === undefined ? {} : { parameters: codec.encodeDer(parameters) }),
  });
}

/**
 * Verify the RFC 3161 token signature, message imprint, nonce/policy, TSA
 * certificate identity, timestamping EKU, certificate validity and explicit
 * trust path. A token is not trusted merely because it is embedded in a PDF.
 */
export async function validateTimeStampToken(
  tokenDer: Uint8Array,
  signatureValue: Uint8Array,
  options: TimeStampTokenValidationOptions,
): Promise<TimeStampTokenValidationResult> {
  const diagnostics: PAdESDiagnostic[] = [];
  const add = (code: string, message: string, severity: "info" | "warning" | "error" = "error"): void => {
    diagnostics.push(diagnostic(code, message, severity));
  };
  const codec = options.codec ?? strictAsn1Codec;

  try {
    const signedData = decodeCmsSignedData(tokenDer, codec, DEFAULT_ASN1_LIMITS);
    const embeddedCertificateValues: readonly Asn1Value[] = signedData.certificates ?? [];
    const embeddedCertificates: readonly Uint8Array[] = Object.freeze(
      embeddedCertificateValues.map((certificate): Uint8Array => codec.encodeDer(certificate)),
    );
    if (signedData.encapContentInfo.contentType !== RFC3161_OIDS.contentTypeTstInfo ||
        signedData.encapContentInfo.content === undefined) {
      throw new TypeError("RFC 3161 TimeStampToken must encapsulate id-ct-TSTInfo content.");
    }
    if (signedData.version !== 3) {
      throw new TypeError("RFC 3161 TimeStampToken CMS SignedData.version must be 3 for id-ct-TSTInfo content.");
    }
    if (signedData.signerInfos.length !== 1) {
      throw new TypeError("RFC 3161 TimeStampToken must contain exactly one TSA SignerInfo.");
    }
    if (signedData.digestAlgorithms.length !== 1) {
      throw new TypeError("RFC 3161 TimeStampToken must declare exactly one digest algorithm.");
    }

    const signer = signedData.signerInfos[0]!;
    const expectedSignerVersion = signer.signerIdentifier.kind === "subject-key-identifier" ? 3 : 1;
    if (signer.version !== expectedSignerVersion) {
      throw new TypeError(
        "RFC 3161 SignerInfo.version must be " + expectedSignerVersion +
        " for its SignerIdentifier choice.",
      );
    }
    const signedAttributes = signer.signedAttributes;
    if (!signedAttributes) {
      throw new TypeError("RFC 3161 TSA SignerInfo must contain signed attributes.");
    }
    const seenAttributeOids = new Set<string>();
    for (const attribute of signedAttributes) {
      if (seenAttributeOids.has(attribute.oid)) {
        throw new TypeError("RFC 3161 TSA signed attributes must not repeat an attribute type.");
      }
      seenAttributeOids.add(attribute.oid);
    }
    if (signedData.digestAlgorithms[0]!.oid !== signer.digestAlgorithm.oid ||
        !parametersAreAbsentOrNull(signedData.digestAlgorithms[0]!.parameters) ||
        !parametersAreAbsentOrNull(signer.digestAlgorithm.parameters)) {
      throw new TypeError("RFC 3161 TSA CMS digestAlgorithms must exactly match SignerInfo.digestAlgorithm.");
    }
    const digestDescriptor = DIGEST_ALGORITHM_REGISTRY.get(signer.digestAlgorithm.oid);
    if (!digestDescriptor) {
      throw new TypeError("RFC 3161 TSA CMS uses an unsupported digest algorithm.");
    }

    if (readContentType(signedAttributes) !== RFC3161_OIDS.contentTypeTstInfo) {
      throw new TypeError("RFC 3161 TSA signed contentType does not identify id-ct-TSTInfo.");
    }
    const expectedContentDigest = createDigest(signer.digestAlgorithm.oid, signedData.encapContentInfo.content);
    const actualContentDigest = readMessageDigest(signedAttributes);
    if (expectedContentDigest.length !== digestDescriptor.outputLength ||
        !equalBytes(expectedContentDigest, actualContentDigest)) {
      throw new TypeError("RFC 3161 TSA signed messageDigest does not match the TSTInfo content.");
    }

    const info: TimeStampInfo = parseTimeStampInfo(signedData.encapContentInfo.content, codec);
    const imprintTarget = options.messageImprintTarget ?? signatureValue;
    if (!(imprintTarget instanceof Uint8Array) || imprintTarget.length === 0) {
      throw new TypeError("RFC 3161 messageImprint target must be a non-empty byte sequence.");
    }
    const imprint = createDigest(info.digestAlgorithmOid, imprintTarget);
    validateTimeStampMessageImprint(info.digestAlgorithmOid, info.messageImprint);
    if (!equalBytes(imprint, info.messageImprint)) {
      throw new TypeError(options.messageImprintTarget === undefined
        ? "RFC 3161 messageImprint does not hash the SignerInfo.signature octets."
        : "RFC 3161 messageImprint does not hash the supplied PDF document-timestamp ByteRange bytes.");
    }

    if (options.expectedRequest) {
      const request = options.expectedRequest;
      if (info.digestAlgorithmOid !== request.digestAlgorithmOid ||
          !equalBytes(info.messageImprint, request.messageImprint)) {
        throw new TypeError("RFC 3161 response messageImprint does not match the submitted TimeStampReq.");
      }
      if (!info.nonce || !equalBytes(info.nonce, request.nonce)) {
        throw new TypeError("RFC 3161 response nonce is missing or does not match the request.");
      }
      if (request.policyOid !== undefined && info.policyOid !== request.policyOid) {
        throw new TypeError("RFC 3161 response policy does not match the requested TSA policy.");
      }
    }

    const references = readCertificateHashReferences(signedAttributes, codec);
    if (!signedData.certificates || signedData.certificates.length === 0) {
      throw new TypeError("RFC 3161 TimeStampToken does not include its TSA certificate.");
    }
    const tsaCertificate = await findTsaCertificate(
      signedData.certificates,
      references,
      options.certificateProvider,
      codec,
    );
    if (!tsaCertificate) {
      throw new TypeError("No unique embedded TSA certificate matches the SigningCertificate attribute.");
    }
    if (!certificateIdentifierMatches(signer.signerIdentifier, tsaCertificate.metadata, codec)) {
      throw new TypeError("RFC 3161 SignerIdentifier does not identify the certificate in SigningCertificate.");
    }
    const metadata = tsaCertificate.metadata;
    if (metadata.isCa === true) {
      throw new TypeError("RFC 3161 TSA certificate must be an end-entity certificate with BasicConstraints CA:FALSE.");
    }
    if (!metadata.keyUsage.includes("digitalSignature") &&
        !metadata.keyUsage.includes("contentCommitment")) {
      throw new TypeError("RFC 3161 TSA certificate must permit digitalSignature or contentCommitment.");
    }
    if (metadata.extendedKeyUsageCritical !== true ||
        metadata.extendedKeyUsage?.length !== 1 ||
        metadata.extendedKeyUsage[0] !== RFC3161_OIDS.idKpTimeStamping) {
      throw new TypeError("RFC 3161 TSA certificate must have a critical, exclusive id-kp-timeStamping EKU.");
    }
    if (info.generationTime.getTime() < metadata.notBefore.getTime() ||
        info.generationTime.getTime() > metadata.notAfter.getTime()) {
      throw new TypeError("TSA certificate is not valid at the token genTime.");
    }
    validateTsaName(info.tsaName, metadata, codec);

    const provider = options.signatureProviders.find((candidate) =>
      algorithmIdentifierMatches(
        toAlgorithmIdentifier(signer.signatureAlgorithm.oid, signer.signatureAlgorithm.parameters, codec),
        candidate.algorithm,
      ),
    );
    if (!provider) {
      add("TSA_SIGNATURE_PROVIDER_UNAVAILABLE", "No explicitly supplied SignatureProvider matches the TSA token signature algorithm.", "warning");
      return Object.freeze({
        status: "unsupported",
        generationTime: info.generationTime,
        policyOid: info.policyOid,
        tsaCertificate: new Uint8Array(tsaCertificate.der),
        diagnostics: Object.freeze(diagnostics),
      });
    }
    const signedAttributeBytes = encodeSignedAttributesForSignature(signedAttributes, codec);
    let signatureValid: boolean;
    try {
      signatureValid = await provider.verify(
        signedAttributeBytes,
        signer.signature,
        metadata.publicKey,
      );
    } catch (error: unknown) {
      add(
        "TSA_SIGNATURE_PROVIDER_ERROR",
        error instanceof Error ? error.message : "Unknown TSA signature-provider error.",
        "warning",
      );
      return Object.freeze({
        status: "indeterminate",
        generationTime: info.generationTime,
        policyOid: info.policyOid,
        tsaCertificate: new Uint8Array(tsaCertificate.der),
        diagnostics: Object.freeze(diagnostics),
      });
    }
    if (!signatureValid) {
      throw new TypeError("RFC 3161 TimeStampToken CMS signature is invalid.");
    }

    const trustProvider = options.trustProvider;
    const trustAnchors = options.trustAnchors ?? [];
    if (!trustProvider || trustAnchors.length === 0) {
      add("TSA_TRUST_INPUTS_MISSING", "TSA path validation requires an injected TrustProvider and explicit trust anchors.", "warning");
      return Object.freeze({
        status: "indeterminate",
        generationTime: info.generationTime,
        policyOid: info.policyOid,
        tsaCertificate: new Uint8Array(tsaCertificate.der),
        diagnostics: Object.freeze(diagnostics),
      });
    }
    const embeddedIntermediates = embeddedCertificateValues
      .filter((certificate): boolean =>
        certificate.tagClass === 0 &&
        certificate.tagNumber === UNIVERSAL.sequence &&
        certificate.constructed,
      )
      .map((certificate): Uint8Array => codec.encodeDer(certificate))
      .filter((certificate): boolean => !equalBytes(certificate, tsaCertificate.der));
    let trust: Awaited<ReturnType<TrustProvider["validate"]>>;
    try {
      trust = await trustProvider.validate({
        certificate: new Uint8Array(tsaCertificate.der),
        intermediates: Object.freeze([
          ...embeddedIntermediates,
          ...(options.intermediates ?? []).map((item) => new Uint8Array(item)),
        ]),
        trustAnchors: Object.freeze(trustAnchors.map((item) => new Uint8Array(item))),
        validationTime: new Date(info.generationTime),
        ...(options.revocationEvidence === undefined
          ? {}
          : { revocationEvidence: Object.freeze(options.revocationEvidence.map((item) => new Uint8Array(item))) }),
      });
    } catch (error: unknown) {
      add(
        "TSA_TRUST_PROVIDER_ERROR",
        error instanceof Error ? error.message : "Unknown TSA trust-provider error.",
        "warning",
      );
      return Object.freeze({
        status: "indeterminate",
        generationTime: info.generationTime,
        policyOid: info.policyOid,
        tsaCertificate: new Uint8Array(tsaCertificate.der),
        diagnostics: Object.freeze(diagnostics),
      });
    }
    if (trust.status === "valid" &&
        (trust.chain.length === 0 ||
          !trust.chain.some((certificate) => equalBytes(certificate, tsaCertificate.der)))) {
      throw new TypeError("TSA TrustProvider returned valid without a certificate path containing the timestamp-authority certificate.");
    }
    if (trust.status !== "valid") {
      add(
        "TSA_CERTIFICATE_PATH_" + trust.status.toUpperCase(),
        "TSA certificate path validation did not return valid at the token genTime.",
        trust.status === "invalid" ? "error" : "warning",
      );
      return Object.freeze({
        status: trust.status === "invalid" ? "invalid" : "indeterminate",
        generationTime: info.generationTime,
        policyOid: info.policyOid,
        tsaCertificate: new Uint8Array(tsaCertificate.der),
        certificateChain: Object.freeze(trust.chain.map((item) => new Uint8Array(item))),
        embeddedCertificates,
        revocationStatus: trust.revocationStatus ?? "not-evaluated",
        diagnostics: Object.freeze(diagnostics),
      });
    }

    return Object.freeze({
      status: "valid",
      generationTime: info.generationTime,
      policyOid: info.policyOid,
      tsaCertificate: new Uint8Array(tsaCertificate.der),
      certificateChain: Object.freeze(trust.chain.map((item) => new Uint8Array(item))),
      embeddedCertificates,
      revocationStatus: trust.revocationStatus ?? "not-evaluated",
      diagnostics: Object.freeze(diagnostics),
    });
  } catch (error: unknown) {
    add("RFC3161_TOKEN_INVALID", error instanceof Error ? error.message : "Unknown RFC 3161 token validation error.");
    return Object.freeze({
      status: "invalid",
      diagnostics: Object.freeze(diagnostics),
    });
  }
}
