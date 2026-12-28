import { describe, expect, it, vi } from "vitest";
import { KEY_ALGORITHMS, KeyId } from "@majikah/majik-key";
import type {
  SignatureHandler,
  SignatureHandlerRegistry,
} from "@majikah/majik-signature";
import {
  createSigningCapabilityResolver,
  type AlgorithmPolicy,
} from "../../../src/core/crypto/capability-resolver.js";
import {
  ALGORITHM_IDENTIFIER_REGISTRY,
  AlgorithmIdentifierRegistry,
  type AlgorithmMapping,
} from "../../../src/core/crypto/algorithm-registry.js";
import {
  PADES_CRYPTOGRAPHIC_POLICY_EDITION,
  PADES_STANDARD_EDITION,
} from "../../../src/core/constants.js";
import type {
  KeyProvider,
  SigningKeyReference,
} from "../../../src/core/crypto/key-provider.js";
import type { CertificateProvider } from "../../../src/core/certificate/certificate-provider.js";

const policy: AlgorithmPolicy = {
  etsiStandard: "ETSI TS 119 312",
  etsiStandardEdition: PADES_CRYPTOGRAPHIC_POLICY_EDITION,
  padesStandard: "ETSI EN 319 142-1",
  padesEdition: PADES_STANDARD_EDITION,
  profile: "B-B",
  operation: "sign",
};
const mapping = (keyId: string, oid = "1.3.101.112"): AlgorithmMapping => ({
  keyId,
  signatureAlgorithm: { oid },
  subjectPublicKeyInfoAlgorithm: { oid },
  digestAlgorithms: ["2.16.840.1.101.3.4.2.1"],
  permittedProfiles: ["B-B", "B-T", "B-LT", "B-LTA"],
});
function handler(keyId: string): SignatureHandler {
  const definition = KEY_ALGORITHMS[keyId as keyof typeof KEY_ALGORITHMS]!;
  return {
    keyId: keyId as never,
    name: keyId,
    standard: definition.standard,
    status: definition.status,
    sizes: { publicKey: 32, privateKey: 64, signature: 64 },
    sign: vi.fn(async () => new Uint8Array()),
    verify: vi.fn(async () => true),
  };
}
function fixture(
  keyId: string,
  handlerOverride?: SignatureHandler,
  mappingOverride?: AlgorithmMapping,
  match = true,
) {
  const definition = KEY_ALGORITHMS[keyId as keyof typeof KEY_ALGORITHMS]!;
  const selected = handlerOverride ?? handler(keyId);
  const handlers = {
    get: vi.fn((id: string) => (id === keyId ? selected : undefined)),
  } as unknown as SignatureHandlerRegistry;
  const keyProvider: KeyProvider = {
    getPublicKey: vi.fn(async () => new Uint8Array([1, 2, 3])),
    withPrivateKey: async <T>(
      _reference: SigningKeyReference,
      _use: (privateKey: Uint8Array) => Promise<T>,
    ): Promise<T> => {
      throw new Error(
        "Private-key access is not used by capability resolution.",
      );
    },
  };
  const certificateProvider: CertificateProvider = {
    inspect: vi.fn(async () => ({
      subject: "CN=Test",
      issuer: "CN=CA",
      serialNumber: new Uint8Array([1]),
      notBefore: new Date(0),
      notAfter: new Date("2100-01-01"),
      publicKeyAlgorithm: {
        oid:
          mappingOverride?.subjectPublicKeyInfoAlgorithm.oid ?? "1.3.101.112",
      },
      publicKey: new Uint8Array([1, 2, 3]),
      keyUsage: ["digitalSignature"],
    })),
    matchesPublicKey: vi.fn(async () => match),
  };
  const resolver = createSigningCapabilityResolver({
    keyAlgorithms: KEY_ALGORITHMS,
    signatureHandlers: handlers,
    algorithmIdentifiers: new AlgorithmIdentifierRegistry(
      mappingOverride ? [mappingOverride] : [mapping(keyId)],
    ),
    keyProvider,
    certificateProvider,
  });
  return { resolver, keyProvider, certificateProvider, handlers, definition };
}
const candidate = (keyId: string) => ({
  keyReference: { id: "account", keyId },
  certificate: new Uint8Array([9]),
});

describe("registry-derived signing capabilities", () => {
  it("requires Majik Key, Majik Signature, mapping, certificate match and selected profile", async () => {
    const { resolver } = fixture(KeyId.ED25519);
    const result = await resolver({
      candidates: [candidate(KeyId.ED25519)],
      algorithmPolicy: policy,
    });
    expect(result).toHaveLength(1);
    expect(result[0]?.supportedOperations).toEqual(["sign"]);
    expect(Object.isFrozen(result)).toBe(true);
  });

  it("does not enable standalone ML-DSA until the ETSI hybrid path is implemented", async () => {
    const mapping = ALGORITHM_IDENTIFIER_REGISTRY.resolveForKey(
      KeyId.ML_DSA_65,
    )!;
    expect(mapping.permittedProfiles).toEqual([]);
    const { resolver } = fixture(KeyId.ML_DSA_65, undefined, mapping);
    expect(
      await resolver({
        candidates: [candidate(KeyId.ML_DSA_65)],
        algorithmPolicy: policy,
      }),
    ).toHaveLength(0);
  });

  it("requires explicit opt-in for an experimental Majik Key identifier", async () => {
    const custom = mapping(KeyId.FALCON_512, "1.3.6.1.4.1.55555.1");
    const { resolver } = fixture(KeyId.FALCON_512, undefined, custom);
    expect(
      await resolver({
        candidates: [candidate(KeyId.FALCON_512)],
        algorithmPolicy: policy,
      }),
    ).toHaveLength(0);
    expect(
      await resolver({
        candidates: [candidate(KeyId.FALCON_512)],
        algorithmPolicy: { ...policy, allowExperimental: true },
      }),
    ).toHaveLength(1);
  });

  it("excludes non-signature keys and identifiers without a registered handler", async () => {
    const nonSignature = fixture(KeyId.ML_KEM_768);
    expect(
      await nonSignature.resolver({
        candidates: [candidate(KeyId.ML_KEM_768)],
        algorithmPolicy: policy,
      }),
    ).toHaveLength(0);
    const missing = fixture(KeyId.ED25519, undefined, mapping("other:key"));
    expect(
      await missing.resolver({
        candidates: [candidate(KeyId.ED25519)],
        algorithmPolicy: policy,
      }),
    ).toHaveLength(0);
  });

  it("excludes certificate key mismatches and missing digitalSignature usage", async () => {
    const mismatch = fixture(KeyId.ED25519, undefined, undefined, false);
    expect(
      await mismatch.resolver({
        candidates: [candidate(KeyId.ED25519)],
        algorithmPolicy: policy,
      }),
    ).toHaveLength(0);
    const invalid = fixture(KeyId.ED25519);
    vi.mocked(invalid.certificateProvider.inspect).mockResolvedValueOnce({
      subject: "CN=x",
      issuer: "CN=CA",
      serialNumber: new Uint8Array([1]),
      notBefore: new Date(0),
      notAfter: new Date("2100-01-01"),
      publicKeyAlgorithm: { oid: "1.3.101.112" },
      publicKey: new Uint8Array([1]),
      keyUsage: [],
    });
    expect(
      await invalid.resolver({
        candidates: [candidate(KeyId.ED25519)],
        algorithmPolicy: policy,
      }),
    ).toHaveLength(0);
  });

  it("denies classical EdDSA as a standalone candidate when quantum resistance is required", async () => {
    const { resolver } = fixture(KeyId.ED25519);
    expect(
      await resolver({
        candidates: [candidate(KeyId.ED25519)],
        algorithmPolicy: { ...policy, quantumResistanceRequired: true },
      }),
    ).toHaveLength(0);
  });

  it("fails closed for a different ETSI edition", async () => {
    const { resolver } = fixture(KeyId.ED25519);
    const changed = {
      ...policy,
      etsiStandardEdition: "V1.0.0",
    } as unknown as AlgorithmPolicy;
    expect(
      await resolver({
        candidates: [candidate(KeyId.ED25519)],
        algorithmPolicy: changed,
      }),
    ).toHaveLength(0);
  });
});
