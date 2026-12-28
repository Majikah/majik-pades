# MajikPAdES Implementation Checklist

This checklist tracks implementation and conformance. A checked item must have a linked PR, test result, or validator evidence. The architecture-only PR does not mark implementation features complete.

## Stage 0 — Architecture and repository

**Status: Complete after the Phase 0 close-out PR is merged.** These checks confirm approved design artifacts only; they do not claim implementation or conformance.

- [x] Approve the architecture specification and low-level Majik integration approach (PR #1).
- [x] Confirm public low-level Majik Signature usage; exclude its native signed-payload/envelope API from PAdES (PR #1).
- [x] Confirm Majik Key owns key custody and define dedicated composite key lifecycle as a cross-repository prerequisite (PR #1).
- [x] Confirm Majik protocol versioning is separate from package SemVer, ETSI editions, and PDF versions (PR #1).
- [x] Approve the exact target source/test folder structure and repository conventions (PR #1, #2).
- [x] Approve repository guidance, README, master plan, roadmap, checklist, and PR template (PR #1–#3).
- [x] Record the published standards inventory and initial normative references (PR #1; finalized in Phase 0 close-out).
- [x] Approve immutable ETSI B-B, B-T, B-LT, and B-LTA profile descriptors and one shared conformance-engine design (PR #2).
- [x] Approve the Majik Key ∩ Majik Signature ∩ CMS/X.509 ∩ certificate/key ∩ ETSI capability gate and experimental opt-in policy (PR #2).
- [x] Approve the pure src/core/utils facade, DRY ownership, and ./profiles / ./utils package export targets (PR #2).
- [x] Approve cross-platform interoperability targets and bidirectional product/profile/algorithm evidence requirements (PR #3).
- [x] Record Adobe Acrobat/Reader and LibreOffice as initial end-user targets and DSS as a separately qualified reference (PR #3).
- [x] Pin the initial published PAdES, CAdES, AdES-procedure, and cryptographic-suite editions (Phase 0 close-out).
- [x] Create the Stage 1 implementation plan; implementation remains gated on review/approval (Phase 0 close-out).

**Close-out evidence:** [Phase 0 close-out record](docs/architecture/phase-0-closeout.md). The implementation milestones below remain unchecked until code, tests, and external evidence exist.

## Stage 1 — Protocol and adapter foundation

- [ ] Create ESM TypeScript package scaffold.
- [ ] Define public MajikPAdES facade.
- [ ] Define immutable MajikPAdESV1 protocol handler.
- [ ] Define protocol registry and supported profile descriptors.
- [ ] Define SignatureProvider, CertificateProvider, TrustProvider, TsaProvider, and PdfBackend contracts.
- [ ] Implement public Majik Signature adapter without importing internal paths.
- [ ] Implement Majik Key adapter without caching private bytes.
- [ ] Define algorithm/OID/digest registry.
- [ ] Add unknown-algorithm and unsupported-parameter failure behavior.
- [ ] Select PDF backend through an incremental-update spike.
- [ ] Select ASN.1 codec through DER and bounded-BER test vectors.

## Stage 2 — PDF and CMS core

- [ ] Parse PDF revisions and signature dictionaries safely.
- [ ] Parse signature fields, field locks, certification signatures, and DocMDP permissions.
- [ ] Implement incremental PDF writing.
- [ ] Preserve every prior signed revision byte-for-byte.
- [ ] Implement signature Contents placeholder reservation.
- [ ] Implement strict ByteRange creation and validation.
- [ ] Reject gaps, overlap, out-of-range offsets, and unmapped bytes.
- [ ] Implement bounded ASN.1 DER encoding/decoding.
- [ ] Implement CMS ContentInfo and SignedData.
- [ ] Implement CMS SignerInfo and one-SignerInfo PAdES enforcement.
- [ ] Implement canonical DER encoding of signed attributes.
- [ ] Implement message-digest and signing-certificate-v2 attributes.
- [ ] Validate CMS structure and algorithm parameters.
- [ ] Test malformed and adversarial PDF/CMS input.

## Stage 3 — PAdES B-B

- [ ] Implement ETSI.CAdES.detached.
- [ ] Implement applicable B-B signed/unsigned attributes.
- [ ] Bind CMS SignerInfo to the supplied X.509 certificate.
- [ ] Verify certificate public key and signer-provider algorithm match.
- [ ] Sign the ByteRange digest through CMS signed attributes.
- [ ] Embed DER SignedData in PDF Contents.
- [ ] Verify created PDF with MajikPAdES.
- [ ] Verify created PDF with at least one independent PAdES validator.
- [ ] Record validator version, PDF version, algorithm, and test result.
- [ ] Test third-party B-B PDF verification for every claimed algorithm provider.

## Stage 4 — PAdES B-T

- [ ] Implement RFC 3161 request generation.
- [ ] Validate TSA response, nonce, imprint, policy, and timestamp token.
- [ ] Validate TSA certificate path under explicit trust policy.
- [ ] Add signature-time-stamp attribute.
- [ ] Handle TSA timeout, malformed response, unavailable server, and invalid token.
- [ ] Verify B-T with an independent validator.

## Stage 5 — PAdES B-LT

- [ ] Resolve certificate chains for signer and TSA.
- [ ] Acquire OCSP/CRL evidence.
- [ ] Validate revocation evidence, responder certificates, freshness, and scope.
- [ ] Add PDF Document Security Store data.
- [ ] Add applicable VRI references.
- [ ] Perform all updates incrementally.
- [ ] Verify B-LT with an independent validator.

## Stage 6 — PAdES B-LTA

- [ ] Implement document-time-stamp signatures.
- [ ] Validate archival timestamp coverage and revision boundaries.
- [ ] Implement archival timestamp renewal workflow.
- [ ] Verify long-term validation evidence and timestamp sequence.
- [ ] Verify B-LTA with an independent validator.

## Stage 7 — Composite hybrid signatures

- [ ] Add dedicated composite key IDs and generation/storage to Majik Key.
- [ ] Ensure composite component keys are freshly generated and never reused as standalone keys.
- [ ] Add standardized Composite ML-DSA handlers to Majik Signature.
- [ ] Implement RFC 10073 X.509 algorithm identifiers.
- [ ] Implement RFC 10082 CMS algorithm identifiers and signature semantics.
- [ ] Add the exact composite OID/parameter mapping.\n- [ ] Confirm composite algorithm eligibility under the applicable ETSI TS 119 312 suite and PAdES profile.
- [ ] Add test vectors for each supported composite profile.
- [ ] Ensure each PAdES signature still contains exactly one SignerInfo.
- [ ] Verify with independent CMS and PDF validators.
- [ ] Mark validator-specific limitations explicitly.
- [ ] Reject arbitrary combinations and prohibit silent single-algorithm downgrade.

## Stage 8 — Security and release

- [ ] Add fuzzing or property-based tests for ASN.1 and PDF parsing.
- [ ] Enforce file, object, nesting, recursion, and allocation limits.
- [ ] Test placeholder overflow and retry before signing.
- [ ] Test signed-revision tampering and later incremental updates.
- [ ] Test malformed certificates and untrusted certificate chains.
- [ ] Test invalid, expired, revoked, stale, and unavailable timestamp/revocation evidence.
- [ ] Ensure embedded certificates never become implicit trust anchors.
- [ ] Ensure overall status can be invalid or indeterminate, not only valid/invalid.
- [ ] Run typecheck, unit tests, build, lint, and package smoke tests.
- [ ] Complete independent validator matrix.
- [ ] Complete security review and release documentation.

## Release gate

A release must not claim a PAdES level unless every applicable normative requirement is covered by automated tests and independent validator evidence. A Majik-generated round trip alone is not sufficient.


## Implementation acceptance — profiles and algorithm capabilities

- [ ] Export B-B, B-T, B-LT, and B-LTA from the canonical profile descriptor module.
- [ ] Ensure profile descriptors/registry are immutable and backed by one requirement source per ETSI edition.
- [ ] Use the same profile conformance engine from signing preflight, verification, inspection, and upgrade planning.
- [ ] Resolve signing algorithms from Majik Key registry ∩ Majik Signature handler registry ∩ CMS/X.509 mapping ∩ certificate/key match ∩ ETSI policy.
- [ ] Reject unknown, non-signature, reserved, unsupported, unimplemented, unmapped, and policy-disallowed identifiers.
- [ ] Require explicit opt-in for experimental identifiers; do not treat experimental implementation as standards approval.
- [ ] Keep hybrid/composite support blocked until dedicated Majik Key keys, Majik Signature handlers, standard CMS/X.509 identifiers, ETSI eligibility, and independent evidence are available.
- [ ] Preserve exactly one SignerInfo per PAdES PDF signature.

## Implementation acceptance — core utilities

- [ ] Add the focused utility modules under `src/core/utils/` with a single explicit `index.ts` barrel.
- [ ] Delegate parsing, construction, profile, and validation behavior to canonical `src/core` owners; do not duplicate domain logic.
- [ ] Keep utilities deterministic and effect-free; inject time/policy/limits as inputs where relevant.
- [ ] Keep key access, signing, HTTP/TSA/OCSP/CRL, filesystem access, and PDF revision writes outside utilities.
- [ ] Ensure migration helpers never rewrite signed PDF revisions and upgrade helpers only produce plans.
- [ ] Add purity, non-mutation, malformed-input consistency, and export-resolution tests.
- [ ] Export `./profiles` from `dist/core/pades/profiles` and `./utils` from `dist/core/utils/index` with matching declarations.


## Cross-platform interoperability — required across Stages 2–8

- [ ] Execute the version-pinned compatibility matrix against Adobe Acrobat / Reader desktop.
- [ ] Execute the version-pinned compatibility matrix against LibreOffice PDF signing/export and validation.
- [ ] Execute tests against the European Commission DSS 6.5.1 as an additional interoperability reference (its documentation currently cites PAdES Part 1 V1.2.1).
- [ ] Add an independent validator/conformance suite that implements the target ETSI EN 319 142-1 V1.3.1 edition.
- [ ] For each advertised profile and eligible Majik Key-backed algorithm, test Majik-created PDF → platform validation.
- [ ] For each supported platform signing workflow, test platform-created PDF → MajikPAdES validation.
- [ ] Record exact product edition, build, OS, PDF version, PAdES level, SubFilter, signature OID/parameters, digest, certificate profile, and result.
- [ ] Test B-B, B-T, B-LT, and B-LTA independently; do not infer higher-level platform support from B-B.
- [ ] Test sequential signatures and incremental saves without corrupting earlier signed revisions.
- [ ] Test certificate trust, revocation, timestamp, DSS, and post-signature modification status separately.
- [ ] Test every stable Majik Key algorithm independently where all standards/capability gates pass; test experimental algorithms only with explicit opt-in.
- [ ] Record applications that recognize the PAdES container but do not support a particular algorithm as algorithm-specific limitations.
- [ ] Do not claim broad compatibility from SubFilter recognition, one algorithm, one direction, one validator, or a Majik-only round trip.
- [ ] Publish product/version/OS/profile/algorithm compatibility evidence with release documentation.
