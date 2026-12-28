# Design: PAdES Profiles, Majik Capability Policy, and Core Utilities

**Date:** 2026-12-28  
**Status:** Approved design — Phase 0 profile and utilities baseline  
**Scope:** Documentation-only follow-up to the initial MajikPAdES architecture. No implementation or package scaffold is included in this change.

## 1. Purpose

This addendum defines three related architectural boundaries:

1. PAdES profiles are immutable descriptions of ETSI document-conformance levels.
2. Signing algorithms are capabilities inherited from Majik Key and Majik Signature, then filtered through CMS/X.509 and ETSI requirements.
3. Common convenience operations are composed from shared `src/core` primitives and exposed through a pure-function utility facade.

These boundaries are designed to keep MajikPAdES standards-compliant without creating competing algorithm registries, duplicating domain logic, or presenting proprietary algorithm combinations as PAdES profiles.

## 2. Decisions

| Concern | Decision |
|---|---|
| PAdES profile source | ETSI EN 319 142-1 V1.3.1 (2026-11) for the initial baseline |
| Initial profile set | B-B, B-T, B-LT, B-LTA |
| Meaning of a profile | A normative PDF/CMS/evidence conformance level, not a signing algorithm preset |
| Profile source module | `src/core/pades/profiles.ts` |
| Profile registry | Immutable, built from the canonical profile descriptors; no duplicate profile lists |
| Conformance engine | One shared engine used by creation preflight, validation, inspection, and augmentation |
| Algorithm identifier source | `@majikah/majik-key` `KeyId` and `KEY_ALGORITHMS` |
| Primitive source | Public `@majikah/majik-signature` handler registry and low-level handler contract |
| Algorithm eligibility | Intersection of Majik Key, Majik Signature, CMS/X.509 encoding, certificate/key match, and ETSI TS 119 312 V2.2.1 (2026-12) policy baseline |
| Algorithm presets | Do not duplicate Majik Signature presets or re-label them as PAdES profiles |
| Shared logic | Domain logic lives once under `src/core`; utilities compose or delegate to it |
| Utility entry point | `src/core/utils/index.ts` |
| Package subpaths | `./profiles` and `./utils`, with explicit ESM and type targets |

## 3. PAdES profile model

### 3.1 Profiles represent standards conformance

The initial public profile identifiers are:

- `PADES_PROFILE_B_B`
- `PADES_PROFILE_B_T`
- `PADES_PROFILE_B_LT`
- `PADES_PROFILE_B_LTA`

The canonical descriptor set is exported as `PADES_PROFILES`. A read-only `PADES_PROFILE_REGISTRY` provides deterministic lookup and enumeration. Suggested public helpers are `getPAdESProfile(id)`, `requirePAdESProfile(id)`, and `listPAdESProfiles()`.

The descriptors belong in `src/core/pades/profiles.ts`, not `src/core/signature/profiles.ts`: they describe PAdES document requirements, not a list of key algorithms. Public names and descriptors must be exported from the `./profiles` package subpath and the root entry point where appropriate.

Each descriptor must identify at least:

- stable profile ID and human-readable name;
- normative standard and exact edition;
- baseline level;
- canonical requirement-set identifier;
- predecessor/cumulative relationship where defined.

Descriptors and registry snapshots must be immutable. The four baseline descriptors are the only built-in profile claims in the first implementation. Arbitrary user-defined profiles must not be accepted as ETSI-conformant profile IDs.

### 3.2 Normative baseline levels

| Level | Required result represented by the profile |
|---|---|
| B-B | Baseline PDF signature and required CMS/CAdES attributes |
| B-T | B-B plus a validated trusted signature timestamp |
| B-LT | B-T plus the validation material required for long-term validation, embedded in the PDF document security store |
| B-LTA | B-LT plus archival document timestamp protection and applicable renewal/evidence requirements |

These are cumulative levels. A marker, caller-supplied label, timestamp-shaped object, or certificate list is not evidence of conformance. The validator must inspect the actual PDF revision, CMS attributes, timestamp token, certificates, revocation evidence, DSS/VRI structures, and archival timestamp chain required by the selected edition.

Part 2 additional PAdES signature profiles and ETSI TS 119 142-3 document-time-stamp profiles are future extensions. They must be represented as separately identified standards/profile families after their exact normative requirements are designed and tested; they must not be silently folded into the four baseline descriptors.

### 3.3 One conformance engine

The canonical rules live under `src/core/pades/`:

```text
src/core/pades/
├── profiles.ts
├── profile-registry.ts
├── baseline-requirements.ts
├── profile-validator.ts
└── attribute-builder.ts
```

Responsibilities:

- `profiles.ts`: canonical immutable descriptors and public profile IDs.
- `profile-registry.ts`: immutable lookup/enumeration over those descriptors; it must not hold a second manually maintained profile catalogue.
- `baseline-requirements.ts`: edition-scoped normative requirement definitions.
- `profile-validator.ts`: shared requirement evaluation over a parsed signature/document snapshot.
- `attribute-builder.ts`: constructs only the attributes required by the selected profile and standard edition, delegating CMS encoding to the CMS layer.

The same conformance engine must be called by signing preflight, signature validation, inspection, and upgrade planning. These entry points may format results differently, but may not independently reimplement profile rules.

The validator returns structured findings with at least `conformant`, `non-conformant`, or `indeterminate` status and stable diagnostic codes. Missing required evidence is non-conformant when its absence is established; unavailable or unparseable evidence is indeterminate where the standard/policy requires that distinction. A cryptographically valid signature is not automatically profile-conformant or trusted.

### 3.4 Profile conformance is independent of algorithm policy

A PAdES profile does not prescribe or invent a Majik algorithm preset. The profile engine checks document structure and normative requirements; a separate algorithm policy decides whether a particular key/signature algorithm is allowed for the operation, edition, and selected trust policy.

This separation prevents an algorithm from becoming "PAdES-compliant" merely because it appears in a preset.

## 4. Majik Key and Majik Signature are the algorithm authority

### 4.1 No independent MajikPAdES algorithm catalogue

MajikPAdES must not create a parallel permanent `KeyId` namespace or duplicate the supported-algorithm list from either dependency.

- Majik Key owns permanent key identifiers, algorithm purpose, implementation status, and stable/experimental/reserved/unsupported lifecycle metadata.
- Majik Signature owns concrete signing and verification handlers for supported identifiers.
- MajikPAdES owns only the standards mappings and policy needed to use those capabilities inside CMS, X.509 certificates, and PAdES.

The integration must use public package exports only. The current public surfaces to build against are Majik Key's `KeyId`, `KEY_ALGORITHMS`, and registry lookup helpers, and Majik Signature's `SIGNATURE_HANDLER_REGISTRY` / `SignatureHandler` contract. Exact dependency versions and minimum versions must be pinned when package scaffolding is implemented.

A `KeyId` existing in the type or enum is not proof that it can be used. Majik Key deliberately includes reserved and unsupported identifiers in its permanent namespace.

### 4.2 Capability intersection and fail-closed gates

An algorithm may be enabled for a specific PAdES operation only when every applicable gate succeeds:

1. **Majik Key:** the identifier exists; its purpose is `signature`; `implemented` is true; and its status is `stable`, or `experimental` with explicit caller opt-in. Reserved, unsupported, unknown, unimplemented, KEM, and key-agreement identifiers are rejected.
2. **Majik Signature:** a public registered handler exists for the same `KeyId`; its standard/status metadata agrees with Majik Key; and the requested sign/verify operation is implemented.
3. **CMS/X.509:** the exact algorithm has a standards-defined AlgorithmIdentifier, parameter encoding, SubjectPublicKeyInfo/certificate representation, and CMS signature semantics implemented by the adapters. An experimental primitive without a valid standards mapping is not eligible.
4. **Key/certificate binding:** the selected Majik Key slot/key handle and the signer's certificate public key correspond to the same algorithm and public key. No implicit conversion or substitute key is allowed.
5. **ETSI policy:** the exact algorithm, key size/parameter set, digest, and intended use are permitted by the applicable edition of ETSI TS 119 312 and the selected PAdES policy.
6. **Operation and evidence:** the requested signing or verification path, certificate parsing, and required test vectors are supported. Independent-validator results are recorded before external compatibility is claimed.

The runtime capability set is derived from these registries and adapters. It is not copied into a second static list. Cache only immutable, version-scoped capability snapshots if needed; never let a cached list outlive the dependency/adapter versions that produced it.

Stable Majik Key algorithms are the default production candidate set. Experimental algorithms require explicit opt-in and still must pass the CMS/X.509 and ETSI gates. Experimental status is not a standards exception. A standards mapping or a Majik handler alone is insufficient to enable PAdES signing.

### 4.3 Hybrid and composite signatures

A PAdES PDF signature under the targeted ETSI baseline has exactly one CMS `SignerInfo`. Existing Majik Signature hybrid presets are not automatically valid composite algorithms and must not be used as several SignerInfo entries or arbitrary concatenated signatures.

A hybrid PAdES operation is eligible only when Majik Key provides the dedicated standardized composite key lifecycle, Majik Signature provides the corresponding composite handler, CMS and X.509 adapters implement the exact standardized identifier/parameters, and ETSI policy plus independent validators permit it. Standalone component keys must not be relabelled or reused as composite key material.

If those conditions are not met, the composite capability remains unavailable; no downgrade or alternate algorithm is silently selected.

### 4.4 Verification of third-party signatures

Third-party RSA, ECDSA, or other signatures may be encountered even when Majik Key does not manage those private keys. Verification support can be supplied by a separately vetted public-key provider, but such support must not be described as a Majik Key signing capability. The interoperability matrix must distinguish Majik-backed signing, Majik-backed verification, and third-party verification.

## 5. Shared core and pure utility facade

### 5.1 Canonical ownership

Repeated logic belongs in one domain module under `src/core`. The utility facade must not become a second implementation layer. This design supersedes the earlier planned top-level `src/utils/` directory: generic byte, Base64, and stream helpers are consolidated under `src/core/utils/` or delegated to their canonical core-domain owner. Do not retain parallel `src/utils` and `src/core/utils` implementations.

- ASN.1 encoding and bounded parsing belong to `src/core/asn1`.
- CMS structures, signed attributes, and encoding belong to `src/core/cms`.
- PDF signature dictionaries, ByteRange, fields, and incremental updates belong to `src/core/pdf`.
- PAdES profile descriptors and conformance belong to `src/core/pades`.
- Key/algorithm resolution belongs to `src/core/crypto` and the Majik adapters.
- Certificate, trust, revocation, and timestamp validation remain in their domain modules.
- Validation reports and integrity checks remain in `src/core/validation`.

If a utility needs behavior already owned by a domain module, it delegates to that module or re-exports the canonical operation. It must not fork the implementation.

### 5.2 Target utility structure

```text
src/core/utils/
├── index.ts
├── bytes.ts
├── base64.ts
├── stream.ts
├── payload.ts
├── constructors.ts
├── parsing.ts
├── inspection.ts
├── profiles.ts
├── migrations.ts
├── upgrades.ts
└── validation.ts
```

- `index.ts`: deliberate public barrel; only stable, documented utilities are exported.
- `bytes.ts`, `base64.ts`, and `stream.ts`: shared pure primitives moved from the earlier planned top-level `src/utils/` location. Each primitive has one canonical implementation; higher-level PDF/CMS modules delegate to it.
- `payload.ts`: convenience builders for standard CMS/PAdES signing inputs, signed attributes, and digest payloads by delegating to the CMS/PDF core. It must never build or invoke Majik's native MJKSIG canonical payload.
- `constructors.ts`: pure constructors for validated request/options/value objects and signature-field specifications. It does not mutate a PDF or access keys.
- `parsing.ts`: convenience entry points over the bounded ASN.1, CMS, certificate, and PDF parsers. No alternate permissive parser is allowed.
- `inspection.ts`: pure summaries of an already parsed PDF/signature snapshot; no network, trust-store discovery, or hidden file access.
- `profiles.ts`: convenience lookup and enumeration over the canonical PAdES profile registry.
- `migrations.ts`: versioned migration/normalization for public configuration and unsigned request data. It must not rewrite historical signed PDF bytes or reinterpret old signatures under new rules.
- `upgrades.ts`: pure upgrade planning from a supplied validation snapshot and explicit inputs (for example, determine which timestamp or validation evidence steps are missing). Actual TSA/OCSP/CRL network access, signing, incremental PDF mutation, and evidence acquisition remain effectful service operations.
- `validation.ts`: pure preflight/normalization helpers that delegate to the shared validation and conformance engine.

### 5.3 Purity and effect boundaries

Utility functions must be deterministic for the same explicit inputs, avoid mutating caller-owned values, and expose no hidden global state. Time, policy, trust anchors, and limits are explicit inputs wherever they affect results.

The following are outside the utility layer:

- private-key retrieval, unlock, signing, or key-store mutation;
- filesystem access and PDF file writes;
- HTTP, TSA, OCSP, CRL, certificate discovery, or other network I/O;
- incremental PDF mutation or archival timestamp renewal;
- implicit trust-store/system-root discovery;
- ambient clock reads where a timestamp/time affects the result.

Those operations belong in the public facade, services, or injected providers, and they consume the pure utility outputs.

### 5.4 Package exports

The package export map must expose these explicit subpaths once the package scaffold is introduced:

```json
{
  "./profiles": {
    "types": "./dist/core/pades/profiles.d.ts",
    "import": "./dist/core/pades/profiles.js",
    "default": "./dist/core/pades/profiles.js"
  },
  "./utils": {
    "types": "./dist/core/utils/index.d.ts",
    "import": "./dist/core/utils/index.js",
    "default": "./dist/core/utils/index.js"
  }
}
```

The `./profiles` path intentionally points to the PAdES profile source, not a copy of Majik Signature's algorithm profile module. The `./utils` path is exactly the shared utility barrel. No parallel top-level `src/utils/` directory is introduced. Root exports should re-export selected stable APIs without creating separate implementations. Export maps must have package-smoke tests for ESM imports and declaration resolution.

## 6. Target tree delta

The existing architecture tree is extended as follows:

```text
src/core/
├── pades/
│   ├── profiles.ts
│   ├── profile-registry.ts
│   ├── baseline-requirements.ts
│   ├── profile-validator.ts
│   └── attribute-builder.ts
└── utils/
    ├── index.ts
    ├── bytes.ts
    ├── base64.ts
    ├── stream.ts
    ├── payload.ts
    ├── constructors.ts
    ├── parsing.ts
    ├── inspection.ts
    ├── profiles.ts
    ├── migrations.ts
    ├── upgrades.ts
    └── validation.ts
```

These paths are an approved design target only. Files are introduced with their implementation milestone, not by this documentation PR.

## 7. Test and acceptance requirements

### Profile tests

- Every exported profile descriptor maps to one exact ETSI edition and a canonical requirement set.
- Descriptors and registry results cannot be mutated by consumers.
- All four levels are cumulative and tested against positive and negative vectors.
- The same conformance engine is used by signing preflight, verification, inspection, and upgrade planning.
- Missing, malformed, unsupported, and indeterminate evidence produces distinct stable diagnostics.
- A signature cannot be promoted to a higher profile by setting a label or omitting checks.
- Exactly one SignerInfo is enforced for each PAdES PDF signature.

### Algorithm tests

- The capability resolver rejects unknown IDs, non-signature purposes, reserved/unsupported/unimplemented entries, and identifiers without a registered Majik Signature handler.
- Majik Signature handler metadata must match the Majik Key registry.
- Stable algorithms are available only when CMS/X.509 and ETSI gates pass.
- Experimental algorithms require explicit opt-in and still fail unless all standards and certificate gates pass.
- KEM and key-agreement algorithms can never enter the signing capability set.
- No MajikPAdES-owned permanent KeyId list or duplicated Majik Signature preset exists.
- Composite tests prove dedicated component-key lifecycle, exact OID/parameters, one SignerInfo, and no standalone-key reuse.

### Utility tests

- Public utility functions are deterministic for equivalent explicit inputs and do not mutate their inputs.
- Utilities call canonical core parsers/builders rather than duplicating their logic.
- Malformed data is bounded and rejected consistently by direct and utility entry points.
- Migration functions never rewrite signed PDF revisions.
- Upgrade planning is pure; effectful execution remains in service/provider APIs.
- Root exports and `./profiles` / `./utils` resolve to the same canonical implementation and declarations.
- Package-smoke tests verify ESM and type subpath exports.

## 8. Non-goals and compatibility claims

- This design does not claim that every algorithm in Majik Key is PAdES-eligible.
- It does not claim universal compatibility with every PDF reader or validator.
- It does not introduce non-standard algorithms, custom OIDs, proprietary PDF SubFilters, or multiple SignerInfo entries.
- It does not add implementation code, a package manifest, build configuration, or CI workflows.
- "PAdES-compliant" claims must always name the exact ETSI edition, profile level, PDF version, algorithm/parameters, and validation evidence. A complete standards-conformance claim applies to the named tested configuration, not every possible combination.

## 9. Review gate

This document is the proposed architectural contract for the next implementation phases. Reviewers should focus on the separation between profile conformance and algorithm policy, the registry-derived capability intersection, and the rule that utilities are pure facades over canonical `src/core` domain logic. The design is accepted. The Stage 1 implementation handoff is documented in [the Stage 1 implementation plan](../plans/2026-12-28-majik-pades-stage-1-implementation.md); implementation remains gated on review and approval of that plan.


## 10. Cross-platform interoperability requirement

Cross-platform compatibility is a design and release requirement. MajikPAdES must target major PDF signing and validation applications, initially Adobe Acrobat/Reader desktop and LibreOffice, with the European Commission Digital Signature Service (DSS) as an ETSI-oriented independent reference validator. The detailed product evidence, target roles, test dimensions, and release gates are defined in [platform-interoperability.md](../../architecture/platform-interoperability.md).

The implementation must test both directions: MajikPAdES-created signatures validated by each target, and target-created signatures validated by MajikPAdES. Test every advertised PAdES level independently and every eligible Majik Key-backed algorithm separately. Also test sequential signatures, incremental saves, timestamps, DSS/validation evidence, PDF 1.7 and PDF 2.0 where applicable, and trust/post-signature-modification reporting.

A platform's recognition of `ETSI.CAdES.detached` proves only that the signature container/SubFilter is a supported format; it does not prove that the platform supports each algorithm, OID, parameter set, certificate profile, or PAdES level. These dimensions require separate evidence. Never introduce an algorithm outside the Majik Key capability policy to satisfy a platform. If a target product cannot validate a supported Majik algorithm, record the precise limitation and do not make a broad compatibility claim.

The release compatibility matrix must name product edition, exact version/build, OS, PDF version, PAdES profile, algorithm OID/parameters, operation direction, trust policy, and test result. Product documentation selects test targets; only actual version-specific tests establish compatibility.


### Exact-edition validator requirement

The European Commission DSS is useful as an independent PAdES interoperability reference. However, its currently published 6.5.1 documentation lists ETSI EN 319 142-1 V1.2.1 (2024-01), while this project targets V1.3.1 (2026-11). Therefore DSS must not be the sole conformance authority for the target edition. Keep DSS in the cross-platform matrix, and add at least one independent validator or conformance suite that explicitly implements the target ETSI edition. The implementation must record each validator's exact standards edition and validation policy.
