import { KEY_ALGORITHMS, KeyId } from "@majikah/majik-key";
import type {
  SignatureHandler,
  SignatureHandlerRegistry,
} from "@majikah/majik-signature";
import {
  PADES_CRYPTOGRAPHIC_POLICY_EDITION,
  PADES_STANDARD_EDITION,
} from "../constants.js";
import type { CertificateProvider } from "../certificate/certificate-provider.js";
import type { KeyProvider, SigningKeyReference } from "./key-provider.js";
import { algorithmIdentifierMatches } from "./algorithm-identifiers.js";
import type { AlgorithmIdentifier } from "./algorithm-identifiers.js";
import {
  AlgorithmIdentifierRegistry,
  type AlgorithmMapping,
} from "./algorithm-registry.js";
import { DIGEST_ALGORITHM_REGISTRY } from "./digest-registry.js";
import type { PAdESProfileId } from "../pades/profiles.js";

/** Exact ETSI/PAdES policy context for one capability resolution. */
export interface AlgorithmPolicy {
  readonly etsiStandard: "ETSI TS 119 312";
  readonly etsiStandardEdition: typeof PADES_CRYPTOGRAPHIC_POLICY_EDITION;
  readonly padesStandard: "ETSI EN 319 142-1";
  readonly padesEdition: typeof PADES_STANDARD_EDITION;
  readonly profile: PAdESProfileId;
  readonly operation: "sign" | "verify";
  /** Permit Majik Key experimental algorithms only when explicitly true. */
  readonly allowExperimental?: boolean;
  /** Disallow classical-only EdDSA candidates for a quantum-resistant signing context. */
  readonly quantumResistanceRequired?: boolean;
}

/** Derived capability after all registry, handler, certificate, and policy gates pass. */
export interface SigningCapability {
  readonly keyId: string;
  readonly standard: string;
  readonly lifecycleStatus: "stable" | "experimental";
  readonly supportedOperations: readonly ("sign" | "verify")[];
  readonly signatureAlgorithm: AlgorithmIdentifier;
  readonly subjectPublicKeyInfoAlgorithm: AlgorithmIdentifier;
  readonly digestRequirements: readonly string[];
  readonly permittedProfiles: readonly PAdESProfileId[];
  readonly policyEdition: typeof PADES_CRYPTOGRAPHIC_POLICY_EDITION;
}

/** One key/certificate pair to evaluate. */
export interface CapabilityCandidate {
  readonly keyReference: SigningKeyReference;
  readonly certificate: Uint8Array;
}

/** Dependencies are the public Majik registries plus injected custody/certificate boundaries. */
export interface CapabilityResolverDependencies {
  readonly keyAlgorithms: typeof KEY_ALGORITHMS;
  readonly signatureHandlers: Pick<SignatureHandlerRegistry, "get">;
  readonly algorithmIdentifiers: AlgorithmIdentifierRegistry;
  readonly keyProvider: KeyProvider;
  readonly certificateProvider: CertificateProvider;
}

/** Return whether a Majik Key lifecycle state is usable under explicit opt-in policy. */
function isEligibleStatus(
  status: string,
  allowExperimental: boolean,
): status is "stable" | "experimental" {
  return (
    status === "stable" || (status === "experimental" && allowExperimental)
  );
}

/** One canonical check for PAdES-eligible Majik Key lifecycle definitions. */
export function isEligiblePAdESKeyAlgorithm(
  keyId: string,
  definition:
    | (typeof KEY_ALGORITHMS)[keyof typeof KEY_ALGORITHMS]
    | undefined,
  allowExperimental: boolean,
): boolean {
  return (
    definition !== undefined &&
    definition.id === keyId &&
    definition.purpose === "signature" &&
    definition.implemented &&
    isEligibleStatus(definition.status, allowExperimental)
  );
}

/** Validate the exact pinned standards context; never substitute another edition silently. */
function isSupportedPolicy(policy: AlgorithmPolicy): boolean {
  return (
    policy.etsiStandard === "ETSI TS 119 312" &&
    policy.etsiStandardEdition === PADES_CRYPTOGRAPHIC_POLICY_EDITION &&
    policy.padesStandard === "ETSI EN 319 142-1" &&
    policy.padesEdition === PADES_STANDARD_EDITION
  );
}

/**
 * Build a fail-closed capability resolver. Any missing, unsupported, malformed,
 * or indeterminate evidence excludes that candidate from the returned set.
 */
export function createSigningCapabilityResolver(
  dependencies: CapabilityResolverDependencies,
): (input: {
  readonly candidates: readonly CapabilityCandidate[];
  readonly algorithmPolicy: AlgorithmPolicy;
}) => Promise<readonly SigningCapability[]> {
  const {
    keyAlgorithms,
    signatureHandlers,
    algorithmIdentifiers,
    keyProvider,
    certificateProvider,
  } = dependencies;
  return async (input) => {
    const policy = input.algorithmPolicy;
    if (!isSupportedPolicy(policy)) return Object.freeze([]);
    const allowExperimental = policy.allowExperimental === true;
    const seen = new Set<string>();
    const capabilities: SigningCapability[] = [];
    for (const candidate of input.candidates) {
      const keyId = candidate.keyReference.keyId;
      if (seen.has(keyId) || !keyId || candidate.keyReference.id.length === 0)
        continue;
      seen.add(keyId);
      const definition = keyAlgorithms[keyId as keyof typeof keyAlgorithms];
      if (!isEligiblePAdESKeyAlgorithm(keyId, definition, allowExperimental))
        continue;

      // EdDSA is a supported baseline option outside a quantum-resistant context.
      // ETSI TS 119 312 V2.2.1 clause 6.2.2.4 requires a hybrid replacement when
      // quantum resistance is required. No composite EdDSA provider is implemented here.
      if (policy.quantumResistanceRequired === true && keyId === KeyId.ED25519)
        continue;

      const handler: SignatureHandler | undefined =
        signatureHandlers.get(keyId);
      if (
        !handler ||
        handler.keyId !== keyId ||
        handler.standard !== definition.standard ||
        handler.status !== definition.status
      )
        continue;
      const mapping: AlgorithmMapping | undefined =
        algorithmIdentifiers.resolveForKey(keyId);
      if (
        !mapping ||
        mapping.keyId !== keyId ||
        !mapping.digestAlgorithms.length ||
        !mapping.digestAlgorithms.every(
          (oid) => DIGEST_ALGORITHM_REGISTRY.get(oid) !== undefined,
        ) ||
        !mapping.permittedProfiles.includes(policy.profile)
      )
        continue;

      try {
        const publicKey = await keyProvider.getPublicKey(
          candidate.keyReference,
        );
        if (!(publicKey instanceof Uint8Array) || publicKey.length === 0)
          continue;
        const metadata = await certificateProvider.inspect(
          candidate.certificate,
        );
        if (
          metadata.isCa === true ||
          !algorithmIdentifierMatches(
            metadata.publicKeyAlgorithm,
            mapping.subjectPublicKeyInfoAlgorithm,
          )
        )
          continue;
        if (
          !metadata.keyUsage.includes("digitalSignature") &&
          !metadata.keyUsage.includes("contentCommitment")
        ) continue;
        if (
          !(await certificateProvider.matchesPublicKey(
            candidate.certificate,
            publicKey,
          ))
        )
          continue;
        capabilities.push(
          Object.freeze({
            keyId,
            standard: definition.standard,
            lifecycleStatus: definition.status as "stable" | "experimental",
            supportedOperations: Object.freeze([policy.operation]),
            signatureAlgorithm: mapping.signatureAlgorithm,
            subjectPublicKeyInfoAlgorithm:
              mapping.subjectPublicKeyInfoAlgorithm,
            digestRequirements: Object.freeze([...mapping.digestAlgorithms]),
            permittedProfiles: Object.freeze([...mapping.permittedProfiles]),
            policyEdition: PADES_CRYPTOGRAPHIC_POLICY_EDITION,
          }),
        );
      } catch {
        // Missing/malformed provider or certificate evidence is indeterminate: never enable.
        continue;
      }
    }
    return Object.freeze(
      capabilities.sort((a, b) => a.keyId.localeCompare(b.keyId)),
    );
  };
}
