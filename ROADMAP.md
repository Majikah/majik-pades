# MajikPAdES Roadmap

The roadmap is capability-based, not date-based. A stage is complete only when its acceptance evidence is recorded in CHECKLIST.md and the interoperability matrix.

| Stage | Milestone | Outcome | Status |
|---|---|---|---|
| 0 | Architecture approval | Approved core/profile designs, Majik capability policy, pure utility boundaries, pinned standards map, source tree, interoperability strategy, repository docs, Stage 1 implementation plan | Complete |
| 1 | Protocol and adapter foundation | Package scaffold, versioned API, provider interfaces, Majik adapters | Not started |
| 2 | PDF/CMS foundation | Safe PDF parser, incremental writer, ByteRange and DER CMS core | Not started |
| 3 | PAdES B-B | Baseline PDF signature creation and validation | Not started |
| 4 | PAdES B-T | RFC 3161 signature timestamp support | Not started |
| 5 | PAdES B-LT | DSS and long-term certificate/revocation evidence | Not started |
| 6 | PAdES B-LTA | Archive document timestamps and renewal | Not started |
| 7 | Composite hybrid PAdES | RFC 10073/10082 Composite ML-DSA through Majik Key/Signature | Blocked by cross-repo key and handler support |
| 8 | Interoperability and release | Bidirectional Adobe/LibreOffice/reference-validator matrix, per-algorithm and per-profile evidence, security hardening, package docs | Not started |

## Stage 0 — Architecture approval

**Status: Complete after the Phase 0 close-out PR is merged.**

- [x] Approve the architecture specification (PR #1).
- [x] Approve the immutable PAdES profile, capability-policy, and pure utility design (PR #2).
- [x] Confirm the public low-level Majik Signature / Majik Key integration boundary and prohibit native MJKSIG payload use (PR #1).
- [x] Confirm one SignerInfo per PDF signature and the dedicated-key composite strategy (PR #1).
- [x] Define the immutable ETSI B-B, B-T, B-LT, and B-LTA profile model (PR #2).
- [x] Define the Majik Key ∩ Majik Signature ∩ CMS/X.509 ∩ certificate/key ∩ ETSI algorithm capability gate (PR #2).
- [x] Define the pure src/core/utils facade and exact ./profiles and ./utils export targets (PR #2).
- [x] Approve bidirectional Adobe Acrobat/Reader and LibreOffice interoperability targets and exact-evidence policy (PR #3).
- [x] Add DSS as a separately qualified reference and require exact-edition conformance evidence (PR #3).
- [x] Approve the target source/test structure, repository guidance, standards inventory, README, checklist, and PR template (PR #1–#3).
- [x] Pin the published initial PAdES, CAdES, AdES-procedure, and cryptographic-suite references (Phase 0 close-out).
- [x] Write the Stage 1 implementation plan (Phase 0 close-out).

The Phase 0 evidence and explicit deferred work are recorded in [phase-0-closeout.md](docs/architecture/phase-0-closeout.md).

## Stage 1 — Protocol and adapter foundation

Implementation handoff: [Stage 1 implementation plan](docs/superpowers/plans/2026-12-28-majik-pades-stage-1-implementation.md).

- Establish package metadata and build/test scripts.
- Add MajikPAdES facade and protocol-handler registry.
- Define signer, verifier, certificate, TSA, and PDF backend providers.
- Map Majik Key identifiers to standards AlgorithmIdentifiers.
- Establish a registry-derived capability resolver backed by Majik Key and Majik Signature, plus a separate standards AlgorithmIdentifier mapping registry and explicit unsupported states. Do not create a MajikPAdES-owned KeyId catalogue.

## Stage 2 — PDF and CMS foundation

- Select and test the PDF incremental-update backend.
- Select and test the ASN.1 codec.
- Implement strict ByteRange and signature placeholder handling.
- Implement CMS structures and DER signed-attribute encoding.
- Add parsing bounds and malformed-input tests.

## Cross-platform compatibility workstream

The [platform interoperability strategy](docs/architecture/platform-interoperability.md) is a cross-cutting requirement for Stages 2–8, not an optional final polish task. Add fixtures and record results as each capability is implemented.

Initial targets:
- Adobe Acrobat / Reader desktop for PAdES creation and validation.
- LibreOffice 26.2+ for PDF signing/export and validation.
- European Commission Digital Signature Service (DSS) 6.5.1 as an additional PAdES interoperability reference. Its docs cite ETSI EN 319 142-1 V1.2.1; also require an independent validator/conformance suite for target V1.3.1.
- Additional products such as Foxit PDF Reader/Editor and PDF-XChange Editor may be added after version-specific planning and testing.

For every supported profile and eligible Majik Key-backed algorithm, test both creation and validation directions, exact versions/builds, PDF version, SubFilter, algorithm OID/parameters, and incremental revision behavior. A platform's PAdES container support does not imply support for all cryptographic algorithms.

## Stage 3 — PAdES B-B

- Implement the B-B attribute/profile requirements from the selected ETSI edition.
- Create DER CMS SignedData with one SignerInfo.
- Embed the signature in a PDF signature dictionary.
- Verify with Majik, Adobe Acrobat/Reader, LibreOffice, and DSS plus an independent validator/conformance suite implementing the target ETSI edition for each advertised algorithm/profile combination.
- Record algorithm-specific compatibility evidence.

## Stage 4 — PAdES B-T

- Add RFC 3161 TSA request and response handling.
- Validate timestamp tokens and TSA certificate paths.
- Add signature timestamp attributes.
- Add timeout, retry, nonce, malformed-token, and unavailable-TSA tests.

## Stage 5 — PAdES B-LT

- Resolve signer and TSA certificate chains.
- Obtain and validate OCSP/CRL evidence.
- Add the appropriate DSS/VRI information incrementally.
- Verify that earlier signatures remain valid and profile status is correctly reported across Acrobat/Reader, LibreOffice, and the reference validator.

## Stage 6 — PAdES B-LTA

- Add document timestamp signatures.
- Implement archival timestamp sequencing and renewal.
- Validate document revisions and preserved validation evidence.
- Test certificate expiration and algorithm-obsolescence scenarios across the supported platform matrix.

## Stage 7 — Composite hybrid support

- Coordinate a dedicated composite keypair addition in Majik Key.
- Coordinate a standardized Composite ML-DSA handler in Majik Signature.
- Implement OID and parameter mapping from RFC 10073/10082.
- Integrate the composite handler through the normal provider interface.
- Prove one SignerInfo, one composite algorithm identifier, and the defined combined signature value.
- Confirm the composite algorithm is permitted by the applicable ETSI TS 119 312 suite and PAdES profile.\n- Record validator adoption and limitations. Do not silently fall back where a validator lacks composite support.

## Stage 8 — Interoperability and release

- Test generated and third-party PDFs in both directions against named application versions: Acrobat/Reader, LibreOffice, and the independent reference validator.
- Add adversarial corpus and parser fuzzing.
- Verify large-file behavior and memory limits.
- Review trust-policy defaults, logs, errors, and private-key handling.
- Finalize package docs, versioning, and release notes.

## Change control

Changes to the order or acceptance criteria must be reflected in MASTERPLAN.md and CHECKLIST.md. New algorithms require standards references, explicit OIDs, parameter rules, test vectors, and independent validation evidence before they can be marked supported.


## Stage 0 follow-up — profiles, algorithm policy, and core utilities

Design documents:
- [Profiles and algorithm capability policy](docs/architecture/profile-model-and-algorithm-policy.md)
- [Core utilities architecture](docs/architecture/core-utils.md)
- [Detailed design addendum](docs/superpowers/specs/2026-12-28-majik-pades-profiles-and-utils-design.md)

Implementation acceptance criteria for the later foundation stages:
- Add the immutable B-B, B-T, B-LT, and B-LTA descriptors in `src/core/pades/profiles.ts` and export them through `./profiles`.
- Implement one immutable profile registry and one edition-aware conformance engine; all workflows delegate to it.
- Resolve algorithm capabilities from the Majik Key public registry and Majik Signature handler registry, then apply CMS/X.509, certificate-binding, and ETSI TS 119 312 gates. Do not maintain a duplicate algorithm list.
- Permit stable algorithms by default; require explicit opt-in for experimental algorithms. Reserved, unsupported, unimplemented, KEM, key-agreement, or unmapped algorithms must fail closed.
- Add the pure utility facade under `src/core/utils/` and export it through `./utils`. Utilities delegate to shared domain modules and do not perform I/O, key operations, or PDF mutation.
- Add conformance, capability-gate, purity, mutation-safety, and package-subpath tests before marking these APIs complete.

No source files or package exports are created by the design-only stage.
