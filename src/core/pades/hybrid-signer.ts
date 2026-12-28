import { KeyId, MajikKey } from "@majikah/majik-key";
import { MajikKeyAdapter } from "../../adapters/majik-key/key-provider.js";
import { MajikSignatureAdapter } from "../../adapters/majik-signature/signer-provider.js";
import type { CertificateProvider } from "../certificate/certificate-provider.js";
import { ALGORITHM_IDENTIFIER_REGISTRY } from "../crypto/algorithm-registry.js";
import { algorithmIdentifierMatches } from "../crypto/algorithm-identifiers.js";
import { SECURITY_LIMITS } from "../security/limits.js";
import { readPlainDataRecord } from "../security/untrusted-input.js";
import { normalizeToBytes, type FileLike } from "../utils/file.js";
import type {
  PAdESHybridSigner,
  PAdESHybridSignerOptions,
  PAdESSigner,
} from "../../protocol/v1/types.js";

/**
 * Build an ephemeral hybrid signer from an unlocked MajikKey account and
 * certificates already issued for both standalone public keys.
 *
 * This function does not issue certificates or infer their issuer. The
 * certificate authority's issuer DN, serial, validity, and signature are
 * supplied in each certificate and remain subject to ordinary trust checks.
 */
export async function createPAdESHybridSigner(
  account: MajikKey,
  rawOptions: PAdESHybridSignerOptions,
  certificateProvider: CertificateProvider,
): Promise<PAdESHybridSigner> {
  if (!(account instanceof MajikKey)) {
    throw new TypeError("PAdES hybrid signer creation requires a MajikKey account.");
  }
  if (account.isLocked) {
    throw new Error("MajikKey is locked. Unlock it before creating a PAdES hybrid signer.");
  }

  const options = readPlainDataRecord(
    rawOptions,
    ["certificates"],
    "PAdES hybrid signer options",
  );
  const certificateInputs = readPlainDataRecord(
    options.certificates,
    ["ed25519", "mlDsa65"],
    "PAdES hybrid signer certificates",
  );

  // Key-slot, registry, handler and CMS/X.509 preflight precedes certificate reads.
  const keyProvider = new MajikKeyAdapter(account);
  const references = keyProvider.hybridReferences();
  const [edCertificate, mlCertificate] = await Promise.all([
    normalizeToBytes(
      certificateInputs.ed25519 as FileLike,
      SECURITY_LIMITS.maxX509CertificateBytes,
    ),
    normalizeToBytes(
      certificateInputs.mlDsa65 as FileLike,
      SECURITY_LIMITS.maxX509CertificateBytes,
    ),
  ]);
  if (edCertificate.length === 0 || mlCertificate.length === 0) {
    throw new TypeError("Both PAdES hybrid signer certificates must be non-empty DER values.");
  }

  const [edMetadata, mlMetadata, edPublic, mlPublic] = await Promise.all([
    certificateProvider.inspect(edCertificate),
    certificateProvider.inspect(mlCertificate),
    keyProvider.getPublicKey(references.ed25519),
    keyProvider.getPublicKey(references.mlDsa65),
  ]);
  const edMapping = ALGORITHM_IDENTIFIER_REGISTRY.resolveForKey(KeyId.ED25519);
  const mlMapping = ALGORITHM_IDENTIFIER_REGISTRY.resolveForKey(KeyId.ML_DSA_65);
  if (!edMapping || !mlMapping) {
    throw new TypeError("PAdES hybrid key algorithms have no CMS/X.509 mapping.");
  }
  if (
    edMetadata.isCa === true ||
    !algorithmIdentifierMatches(edMetadata.publicKeyAlgorithm, edMapping.subjectPublicKeyInfoAlgorithm) ||
    (!edMetadata.keyUsage.includes("digitalSignature") &&
      !edMetadata.keyUsage.includes("contentCommitment")) ||
    !(await certificateProvider.matchesPublicKey(edCertificate, edPublic))
  ) {
    throw new TypeError("Ed25519 signer certificate does not match the MajikKey public key or signing usage.");
  }
  if (
    mlMetadata.isCa === true ||
    !algorithmIdentifierMatches(mlMetadata.publicKeyAlgorithm, mlMapping.subjectPublicKeyInfoAlgorithm) ||
    (!mlMetadata.keyUsage.includes("digitalSignature") &&
      !mlMetadata.keyUsage.includes("contentCommitment")) ||
    !(await certificateProvider.matchesPublicKey(mlCertificate, mlPublic))
  ) {
    throw new TypeError("ML-DSA-65 signer certificate does not match the MajikKey public key or signing usage.");
  }

  const signatures = new MajikSignatureAdapter(
    keyProvider,
    ALGORITHM_IDENTIFIER_REGISTRY,
  );
  const ed25519: PAdESSigner = Object.freeze({
    certificate: new Uint8Array(edCertificate),
    provider: signatures.require(KeyId.ED25519),
    keyReference: references.ed25519,
    keyProvider,
  });
  const mlDsa65: PAdESSigner = Object.freeze({
    certificate: new Uint8Array(mlCertificate),
    provider: signatures.require(KeyId.ML_DSA_65),
    keyReference: references.mlDsa65,
    keyProvider,
  });
  return Object.freeze({
    ed25519,
    mlDsa65,
    assertUnlocked: (): void => {
      // Re-check lock state and key-slot/registry eligibility on every signing call.
      keyProvider.hybridReferences();
    },
  });
}
