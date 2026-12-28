# PAdES Profiles and Algorithm Capability Policy

This document is the operational reference for profile identity, conformance evaluation, and algorithm eligibility. The detailed rationale and target file tree are in [the profiles and utilities design addendum](../superpowers/specs/2026-12-28-majik-pades-profiles-and-utils-design.md).

## Profiles are ETSI conformance levels

The initial immutable built-in profiles are:

| Public identifier | Standard | Meaning |
|---|---|---|
| `PADES_PROFILE_B_B` | ETSI EN 319 142-1 V1.3.1 | Baseline signature |
| `PADES_PROFILE_B_T` | ETSI EN 319 142-1 V1.3.1 | Baseline signature with validated signature timestamp |
| `PADES_PROFILE_B_LT` | ETSI EN 319 142-1 V1.3.1 | Long-term validation material embedded |
| `PADES_PROFILE_B_LTA` | ETSI EN 319 142-1 V1.3.1 | Archival document timestamp protection |

The descriptors live in `src/core/pades/profiles.ts` and are exposed by the `./profiles` package subpath. They describe normative document requirements, not algorithm combinations. The profile registry is a read-only view of the one canonical descriptor set.

Profile requirement definitions are edition-scoped. One shared conformance engine evaluates them for signing preflight, verification, inspection, and upgrade planning. No entry point may implement its own partial copy of the rules.

B-T, B-LT, and B-LTA are cumulative. A timestamp or embedded certificate list alone does not prove the relevant level. Validation must assess all required attributes, timestamp tokens, validation evidence, DSS/VRI content, revisions, and archival timestamps for the selected ETSI edition.

## Algorithm eligibility is a separate policy

The initial cryptographic-suite baseline is **ETSI TS 119 312 V2.2.1 (2026-12)**. The algorithm resolver must use this published edition for its initial policy decisions and record the edition in capability/validation evidence. Recheck ETSI publications before each release; do not silently change the V1 protocol's historical policy.

MajikPAdES does not own a permanent algorithm ID list. The supported set for an operation is derived from the intersection of:

1. **Majik Key registry:** a known `KeyId`, purpose `signature`, `implemented: true`, and status `stable`; `experimental` requires explicit opt-in. Reserved, unsupported, unimplemented, KEM, and key-agreement IDs are excluded.
2. **Majik Signature registry:** a registered low-level handler for the same identifier, with metadata consistent with Majik Key and the requested operation implemented.
3. **CMS/X.509 mapping:** a valid standards-defined AlgorithmIdentifier, parameters, SubjectPublicKeyInfo/certificate mapping, and CMS signature semantics are implemented.
4. **Key/certificate binding:** the Majik Key handle and signer certificate resolve to the same algorithm and public key.
5. **ETSI crypto policy:** the selected algorithm, parameters, digest, and intended use are allowed by ETSI TS 119 312 V2.2.1 (2026-12) and PAdES requirements.
6. **Evidence:** exact algorithm/profile combinations have appropriate vectors and, before external claims, independent-validator results.

The authoritative Majik Key registry currently exposes metadata through public exports such as `KeyId` and `KEY_ALGORITHMS`; Majik Signature exposes the registered low-level signing handlers. MajikPAdES must consume these public contracts rather than duplicate their data. A value present in `KeyId` may be reserved or unsupported and is not automatically usable.

Stable algorithms are the default production candidates. Experimental algorithms are opt-in only and are not exempt from CMS/X.509, certificate, or ETSI constraints. No algorithm is enabled merely because the primitive implementation exists.

## Composite signatures

Each PAdES PDF signature has exactly one CMS `SignerInfo`. Do not express a Majik hybrid preset as several signers or an ad hoc concatenation. A composite algorithm is eligible only after dedicated composite keys exist in Majik Key, the corresponding handler exists in Majik Signature, the exact standard OID/parameters and certificate representation are implemented, and ETSI/validator requirements are satisfied. Standalone component key material must not be relabelled as composite material.

## Compatibility vocabulary

The interoperability matrix distinguishes:
- Majik-backed signing;
- Majik-backed verification;
- third-party public-key verification;
- standards/profile conformance;
- validator-specific compatibility.

Never claim a universal "works with PDF readers" result. Every external claim names the validator and version, PDF version, PAdES profile, algorithm/OID and parameters, direction, and test result.
