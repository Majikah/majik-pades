# Phase 7 Implementation Plan — Majik Key-backed hybrid PAdES

## Goal

Allow MajikPAdES to use one existing, unlocked Majik Key account for an Ed25519 + ML-DSA-65 hybrid signing workflow. Both standalone key slots are mandatory:

`KeyId.ED25519` and `KeyId.ML_DSA_65`.

All orchestration, PAdES policy, certificate association, CMS processing, incremental PDF updates, and combined verification remain inside MajikPAdES. No source changes or unpublished dependencies are required in Majik Key or Majik Signature.

## Standards and encoding decision

ETSI EN 319 142-1 V1.3.1 clause 4.1 requires exactly one CMS SignerInfo per PDF signature. The requested pair is two existing standalone key algorithms, not an RFC 10073 composite algorithm, so it must not be encoded as a custom concatenated public key/signature or under an RFC composite OID.

The workflow creates two ordinary PAdES signatures in sequence:

1. Ed25519 in the first PDF incremental revision.
2. ML-DSA-65 in a later incremental revision.

Each signature has its own signature field, certificate, AlgorithmIdentifier, CMS SignedData and one SignerInfo. Each certificate must bind the corresponding standalone public key. Both component operations must succeed; no single-component fallback is permitted.

## Required key preflight

- Resolve the fixed profile tuple from the Majik Key namespace.
- Require the supplied Majik Key account to contain both standalone key slots. Majik Key's default core set includes Ed25519 but not ML-DSA-65; the caller must explicitly create/add ML-DSA-65 to the account.
- Require both registry entries to exist, have purpose `signature`, be implemented, and be stable or explicitly allowed experimental algorithms.
- Require the account to be unlocked.
- Perform all of these checks before parsing signer certificates, preparing an incremental PDF revision, or accessing private-key material.
- Use the existing MajikKeyAdapter's scoped private-key callback and temporary-buffer wiping.

## CMS / X.509 policy

- Ed25519 uses OID `1.3.101.112`; CMS signed attributes use SHA-512.
- ML-DSA-65 uses OID `2.16.840.1.101.3.4.3.18`; AlgorithmIdentifier parameters are absent.
- RFC 9882 requires SHA-512 support for ML-DSA in CMS. ML-DSA-65's allowed digest set excludes SHA-256. The profile selects SHA-512.
- Both certificates must pass the existing certificate SubjectPublicKeyInfo and public-key binding checks.
- ML-DSA-65 must remain blocked for ordinary standalone PAdES signing. Its B-B/B-T permission is available only to this internal paired workflow.
- RFC 10073 composite OIDs .39, .45 and .48 are not used by this workflow. The separate .45 ML-DSA-65 + ECDSA P-256 composite retains PAdES profile eligibility under ETSI TS 119 312 V2.2.1 Table 3.3, but remains blocked from end-to-end signing until dedicated upstream key and handler support is released. OIDs .39 and .48 remain recognition-only as algorithm-level PAdES signers.
- ETSI TS 119 312 V2.2.1 clause 6.4.1, Note 1, permits the selected Ed25519 + ML-DSA-65 protocol-level PAdES hybrid as two PDF signatures in separate fields, where the later signature's ByteRange covers the earlier one.

## API and implementation layers

1. **Profile:** export `SIGNATURE_PROFILE_PADES_ED25519_MLDSA65`, the tuple `[KeyId.ED25519, KeyId.ML_DSA_65]`.
2. **Majik Key adapter:** add fail-closed account slot checks and return two opaque account-bound references only when both are present.
3. **Hybrid service:** create two normal PAdESSigner inputs and invoke the existing baseline service twice, in fixed order, against the evolving PDF bytes.
4. **Protocol facade:** expose `signHybrid` and `verifyHybrid` through MajikPAdES.
5. **Verification:** locate the two named fields, require their standalone signature OIDs, preserve independent reports, and return `valid` only when both are valid.
6. **Documentation and tests:** synchronize MASTERPLAN, ROADMAP and CHECKLIST; test missing-key preflight and algorithm/digest policy.

## Security and failure behavior

- A missing key slot, locked account, disabled registry entry, invalid certificate binding, signing error, unsupported profile, malformed signature, or invalid component must fail closed.
- The API requires two distinct PDF signature fields and two certificates.
- The service does not create a multi-SignerInfo CMS object, proprietary composite OID, combined SPKI, or custom signature encoding.
- ML-DSA-65 is not enabled as an ordinary standalone PAdES profile.
- The operation returns the final PDF only after both serial signatures succeed.

## Exit criteria

Run `npm run check`; exercise real Majik Key accounts with both keys; test certificate/key binding and two successive PDF revisions; verify both components including negative/tampering cases; validate RFC 9882 digest/parameter semantics; and record independent PAdES validator evidence for the exact ETSI edition and algorithm pair. Source code or a Majik-only round trip alone does not establish external interoperability.
