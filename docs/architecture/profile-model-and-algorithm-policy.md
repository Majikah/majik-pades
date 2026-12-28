# PAdES Profiles and Algorithm Capability Policy

This document is the operational reference for profile identity, conformance evaluation, and algorithm eligibility. The detailed rationale and target file tree are in [the profiles and utilities design addendum](../superpowers/specs/2026-12-28-majik-pades-profiles-and-utils-design.md).

## Profiles are ETSI conformance levels

The initial immutable built-in profiles are:

| Public identifier | Standard | Meaning |
|---|---|---|
| \`PADES_PROFILE_B_B\` | ETSI EN 319 142-1 V1.3.1 | Baseline signature |
| \`PADES_PROFILE_B_T\` | ETSI EN 319 142-1 V1.3.1 | Baseline signature with validated signature timestamp |
| \`PADES_PROFILE_B_LT\` | ETSI EN 319 142-1 V1.3.1 | Long-term validation material embedded |
| \`PADES_PROFILE_B_LTA\` | ETSI EN 319 142-1 V1.3.1 | Archival document timestamp protection |

The descriptors live in \`src/core/pades/profiles.ts\` and are exposed by the \`./profiles\` package subpath. They describe normative document requirements, not algorithm combinations. The profile registry is a read-only view of the one canonical descriptor set.

Profile requirement definitions are edition-scoped. One shared conformance engine evaluates them for signing preflight, verification, inspection, and upgrade planning. No entry point may implement its own partial copy of the rules.

B-T, B-LT, and B-LTA are cumulative. A timestamp or embedded certificate list alone does not prove the relevant level. Validation must assess all required attributes, timestamp tokens, validation evidence, DSS/VRI content, revisions, and archival timestamps for the selected ETSI edition.

## Algorithm eligibility is a separate policy

The initial cryptographic-suite baseline is **ETSI TS 119 312 V2.2.1 (2026-12)**. The algorithm resolver uses this pinned edition as its policy context and records the edition in capability evidence. Recheck ETSI publications before each release; do not silently change the V1 protocol's historical policy.

MajikPAdES does not own a permanent algorithm ID list. A capability for an operation is derived from the intersection of:

1. **Majik Key registry:** a known \`KeyId\`, purpose \`signature\`, \`implemented: true\`, and status \`stable\`; \`experimental\` requires explicit opt-in. Reserved, unsupported, unimplemented, KEM, and key-agreement IDs are excluded.
2. **Majik Signature registry:** a registered low-level handler for the same identifier, with metadata consistent with Majik Key and the requested operation implemented.
3. **CMS/X.509 mapping:** a valid standards-defined AlgorithmIdentifier, exact parameters, SubjectPublicKeyInfo/certificate mapping, and CMS signature semantics.
4. **Key/certificate binding:** the Majik Key handle and signer certificate resolve to the same algorithm and public key.
5. **ETSI crypto policy:** the selected algorithm, parameters, digest, composition, and intended use are allowed by ETSI TS 119 312 V2.2.1 (2026-12) and the applicable PAdES requirements.
6. **Evidence:** exact algorithm/profile combinations have appropriate vectors and, before external claims, independent-validator results.

The authoritative Majik Key registry exposes metadata through public exports such as \`KeyId\` and \`KEY_ALGORITHMS\`; Majik Signature exposes the registered low-level signing handlers. MajikPAdES consumes those public contracts rather than duplicate their data. A value present in \`KeyId\` may be reserved or unsupported and is not automatically usable.

### ETSI hybrid-signature constraints

The following policy is based on the [official published ETSI TS 119 312 V2.2.1 (2026-12)](https://www.etsi.org/deliver/etsi_ts/119300_119399/119312/02.02.01_60/ts_119312v020201p.pdf):

- Clause 6.2.2.4 treats EdDSA (including Ed25519) as a recommended mechanism, but says it must not be used standalone when quantum resistance is required.
- Clause 6.2.2.5 says ML-DSA should be used in a hybrid signature with a classically secure component and should not be used standalone for signature creation. ML-DSA-44 is restricted to cases where ML-DSA-65 or ML-DSA-87 is not feasible.
- Clause 6.4 and Table 3.3 define recommended algorithm-level hybrid combinations, including Ed25519 + ML-DSA-65 for general purpose.
- Table 4 lists ML-DSA signature suites as hybrid components; its note states that the ML-DSA suites are intended to be used as components of hybrid signatures.
- Annex A, Table A.1 applies the hash-function and signature-algorithm requirements to CAdES/PAdES. It distinguishes issuer from user requirements and expressly points ML-DSA/SLH-DSA use to clauses 6.2.2.5, 6.2.2.6 and 6.4.

Consequently, the initial CMS/X.509 registry retains ML-DSA OID and parameter mappings for standards-aware parsing and future CMS composition, but its \`permittedProfiles\` list is empty. The capability resolver must not expose a standalone ML-DSA PAdES signing capability. Enabling it requires a complete ETSI-approved hybrid construction, the matching dedicated composite key/provider and certificate representation, and the applicable CMS/PAdES encoding.

ETSI EN 319 142-1 allows only one CMS \`SignerInfo\` in a PDF signature. A protocol-level hybrid may use separate PDF signatures in separate signature fields, each with its own component algorithm; an algorithm-level hybrid is a composite signature. Do not implement either by placing multiple \`SignerInfo\` values into one PDF signature. The dedicated composite path remains deferred until the cross-repository key and handler prerequisites are met.

Stable algorithms are the default production candidates. Experimental algorithms are opt-in only and are not exempt from CMS/X.509, certificate, or ETSI constraints. No algorithm is enabled merely because the primitive implementation exists. A quantum-resistant signing context also excludes standalone EdDSA until an approved hybrid provider is implemented.

## Composite signatures

Each PAdES PDF signature has exactly one CMS \`SignerInfo\`. Do not express a Majik hybrid preset as several signers or an ad hoc concatenation. A composite algorithm is eligible only after dedicated composite keys exist in Majik Key, the corresponding handler exists in Majik Signature, the exact standard OID/parameters and certificate representation are implemented, and ETSI/validator requirements are satisfied. Standalone component key material must not be relabelled as composite material.

## Compatibility vocabulary

The interoperability matrix distinguishes:

- Majik-backed signing;
- Majik-backed verification;
- third-party public-key verification;
- standards/profile conformance;
- validator-specific compatibility.

Never claim a universal "works with PDF readers" result. Every external claim names the validator and version, PDF version, PAdES profile, algorithm/OID and parameters, direction, and test result.
