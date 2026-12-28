import { describe, expect, it } from "vitest";
import {
  ALGORITHM_IDENTIFIER_REGISTRY,
  AlgorithmIdentifierRegistry,
  MAJIK_ALGORITHM_MAPPINGS,
} from "../../../src/core/crypto/algorithm-registry.js";
import { DIGEST_ALGORITHM_REGISTRY } from "../../../src/core/crypto/digest-registry.js";
import { KeyId } from "@majikah/majik-key";

describe("standards AlgorithmIdentifier registry", () => {
  it("maps Majik Key identifiers to explicit signature and SPKI OIDs", () => {
    const ed = ALGORITHM_IDENTIFIER_REGISTRY.resolveForKey(KeyId.ED25519);
    const mlDsa = ALGORITHM_IDENTIFIER_REGISTRY.resolveForKey(KeyId.ML_DSA_87);
    const mlDsa65 = ALGORITHM_IDENTIFIER_REGISTRY.resolveForKey(KeyId.ML_DSA_65);
    expect(ed?.signatureAlgorithm.oid).toBe("1.3.101.112");
    expect(ed?.digestAlgorithms).toEqual(["2.16.840.1.101.3.4.2.3"]);
    expect(mlDsa65?.digestAlgorithms).toEqual(["2.16.840.1.101.3.4.2.3"]);
    expect(mlDsa?.signatureAlgorithm.oid).toBe("2.16.840.1.101.3.4.3.19");
    expect(
      ALGORITHM_IDENTIFIER_REGISTRY.resolveByOid("2.16.840.1.101.3.4.3.19")
        ?.keyId,
    ).toBe(KeyId.ML_DSA_87);
  });

  it("does not authorize standalone ML-DSA for any PAdES baseline profile", () => {
    for (const keyId of [KeyId.ML_DSA_44, KeyId.ML_DSA_65, KeyId.ML_DSA_87]) {
      expect(
        ALGORITHM_IDENTIFIER_REGISTRY.resolveForKey(keyId)?.permittedProfiles,
      ).toEqual([]);
    }
    expect(
      ALGORITHM_IDENTIFIER_REGISTRY.resolveForKey(KeyId.ED25519)
        ?.permittedProfiles,
    ).toEqual(["B-B", "B-T", "B-LT", "B-LTA"]);
  });

  it("permits the ETSI-recommended P-256 composite while keeping Ed25519 composite OIDs recognition-only", () => {
    const p256KeyId = KeyId.COMPOSITE_ML_DSA_65_ECDSA_P256;
    const ed25519KeyId = KeyId.COMPOSITE_ML_DSA_65_ED25519;
    const ed25519_44KeyId = KeyId.COMPOSITE_ML_DSA_44_ED25519;
    const p256 = ALGORITHM_IDENTIFIER_REGISTRY.resolveForKey(p256KeyId);
    const ed25519 = ALGORITHM_IDENTIFIER_REGISTRY.resolveForKey(ed25519KeyId);
    const ed25519_44 = ALGORITHM_IDENTIFIER_REGISTRY.resolveForKey(ed25519_44KeyId);

    expect(p256?.signatureAlgorithm).toEqual({ oid: "1.3.6.1.5.5.7.6.45" });
    expect(p256?.subjectPublicKeyInfoAlgorithm).toEqual({ oid: "1.3.6.1.5.5.7.6.45" });
    expect(p256?.digestAlgorithms).toEqual(["2.16.840.1.101.3.4.2.3"]);
    expect(p256?.permittedProfiles).toEqual(["B-B", "B-T", "B-LT", "B-LTA"]);

    expect(ed25519?.signatureAlgorithm).toEqual({ oid: "1.3.6.1.5.5.7.6.48" });
    expect(ed25519?.subjectPublicKeyInfoAlgorithm).toEqual({ oid: "1.3.6.1.5.5.7.6.48" });
    expect(ed25519?.digestAlgorithms).toEqual(["2.16.840.1.101.3.4.2.3"]);
    expect(ed25519?.permittedProfiles).toEqual([]);

    expect(ed25519_44?.signatureAlgorithm).toEqual({ oid: "1.3.6.1.5.5.7.6.39" });
    expect(ed25519_44?.subjectPublicKeyInfoAlgorithm).toEqual({ oid: "1.3.6.1.5.5.7.6.39" });
    expect(ed25519_44?.digestAlgorithms).toEqual(["2.16.840.1.101.3.4.2.3"]);
    expect(ed25519_44?.permittedProfiles).toEqual([]);
  });

  it("requires absent parameters for all recognized RFC 10073 composite AlgorithmIdentifiers", () => {
    for (const oid of ["1.3.6.1.5.5.7.6.39", "1.3.6.1.5.5.7.6.45", "1.3.6.1.5.5.7.6.48"]) {
      expect(ALGORITHM_IDENTIFIER_REGISTRY.resolveIdentifier({ oid })?.signatureAlgorithm.oid).toBe(oid);
      expect(ALGORITHM_IDENTIFIER_REGISTRY.resolveIdentifier(
        { oid, parameters: Uint8Array.of(5, 0) },
      )).toBeUndefined();
      expect(ALGORITHM_IDENTIFIER_REGISTRY.resolveIdentifier(
        { oid, parameters: new Uint8Array() },
        "subjectPublicKeyInfo",
      )).toBeUndefined();
      expect(ALGORITHM_IDENTIFIER_REGISTRY.resolveIdentifier(
        { oid },
        "subjectPublicKeyInfo",
      )?.subjectPublicKeyInfoAlgorithm.oid).toBe(oid);
    }
  });

  it("matches OIDs only with the exact registered parameter form", () => {
    expect(
      ALGORITHM_IDENTIFIER_REGISTRY.resolveIdentifier({ oid: "1.3.101.112" })
        ?.keyId,
    ).toBe(KeyId.ED25519);
    expect(
      ALGORITHM_IDENTIFIER_REGISTRY.resolveIdentifier({
        oid: "1.3.101.112",
        parameters: new Uint8Array(),
      }),
    ).toBeUndefined();
    expect(
      ALGORITHM_IDENTIFIER_REGISTRY.resolveIdentifier({
        oid: "1.3.101.112",
        parameters: new Uint8Array([5, 0]),
      }),
    ).toBeUndefined();
    expect(
      ALGORITHM_IDENTIFIER_REGISTRY.resolveIdentifier(
        { oid: "1.3.101.112" },
        "subjectPublicKeyInfo",
      )?.keyId,
    ).toBe(KeyId.ED25519);
  });

  it("keeps digest references resolvable", () => {
    for (const mapping of MAJIK_ALGORITHM_MAPPINGS)
      for (const oid of mapping.digestAlgorithms)
        expect(DIGEST_ALGORITHM_REGISTRY.get(oid)).toBeDefined();
  });

  it("returns detached mapping values and rejects duplicate entries", () => {
    const registry = new AlgorithmIdentifierRegistry(MAJIK_ALGORITHM_MAPPINGS);
    registry
      .resolveForKey(KeyId.ED25519)!
      .signatureAlgorithm.parameters?.fill(9);
    expect(registry.resolveForKey(KeyId.ED25519)?.signatureAlgorithm.oid).toBe(
      "1.3.101.112",
    );
    expect(
      () =>
        new AlgorithmIdentifierRegistry([
          MAJIK_ALGORITHM_MAPPINGS[0]!,
          MAJIK_ALGORITHM_MAPPINGS[0]!,
        ]),
    ).toThrow(/duplicate/);
  });

  it("does not invent mappings for unrelated Majik key purposes", () => {
    expect(
      ALGORITHM_IDENTIFIER_REGISTRY.resolveForKey(KeyId.ML_KEM_768),
    ).toBeUndefined();
  });
});
