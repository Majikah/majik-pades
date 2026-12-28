# MajikPAdES Phase 0 Close-out

**Phase:** 0 — Architecture and repository foundation  
**Status:** Architecture and design deliverables complete; final close-out is this PR  
**Implementation status:** Not started  
**Scope:** Documentation and design baseline only

## Purpose

Phase 0 establishes an approved, reviewable architecture and a complete implementation handoff. It does not implement a PDF signer, CMS codec, PAdES validator, or package runtime.

The Phase 0 baseline is assembled by the merged architecture, profile/utilities, and cross-platform interoperability PRs, then finalized by this close-out change.

## Accepted design record

| PR | Accepted deliverable | Result |
|---|---|---|
| [#1 — Establish MajikPAdES architecture](https://github.com/Majikah/majik-pades/pull/1) | Product intent and scope; low-level Majik Signature integration; Majik Key custody; PDF/CMS signing pipeline; protocol versioning; standards baseline; exact target tree; repository guidance and initial roadmap | Merged |
| [#2 — Define PAdES profiles and shared utilities](https://github.com/Majikah/majik-pades/pull/2) | ETSI baseline profile model; registry-derived algorithm policy; immutable profile registry; pure core utility architecture; exact ./profiles and ./utils export targets; DRY ownership | Merged |
| [#3 — Require cross-platform PAdES interoperability](https://github.com/Majikah/majik-pades/pull/3) | Adobe Acrobat/Reader and LibreOffice targets; DSS reference role; bidirectional product/profile/algorithm matrix; version-pinned evidence and release gates | Merged |
| Phase 0 close-out | Pin published standards editions; mark architecture approvals; synchronize roadmap/checklist; add Stage 1 implementation plan | In this PR |

## Approved architecture baseline

- MajikPAdES uses public low-level Majik Signature handlers and Majik Key custody. It does not use Majik's native canonical payload, envelope, or PDF trailer as PAdES signature material.
- The PDF signature uses the ISO 32000 signature dictionary, ByteRange, DER CMS/CAdES SignedData, and ETSI.CAdES.detached.
- Each PDF signature has exactly one CMS SignerInfo. Multi-party signing uses separate sequential signatures and incremental revisions.
- Majik Key owns permanent KeyIds and algorithm lifecycle metadata. Majik Signature owns cryptographic handlers. MajikPAdES derives capabilities through the registry/handler intersection and standards/certificate policy gates; it owns no duplicate permanent algorithm allowlist.
- Stable Majik Key signature algorithms are production candidates by default. Experimental algorithms require explicit opt-in and must pass every standards gate. Reserved, unsupported, unimplemented, KEM, key-agreement, unmapped, and disallowed identifiers fail closed.
- ETSI PAdES B-B, B-T, B-LT, and B-LTA are document-conformance profiles, not algorithm presets. One immutable descriptor source and one shared conformance engine are required.
- Shared logic belongs under src/core. The only public utility barrel is src/core/utils/index.ts; it delegates to domain modules and has no hidden I/O, key custody, or PDF mutation.
- Cross-platform compatibility is a release requirement. Adobe Acrobat/Reader and LibreOffice are end-user targets; DSS is an additional reference. Container, algorithm, profile, trust, and application-version support are tested separately in both directions.
- No claim of full conformance or broad product compatibility is made until the named profiles, algorithms, product builds, and exact ETSI edition have independent test evidence.

## Pinned standards baseline

- PAdES: ETSI EN 319 142-1 V1.3.1 (2026-11).
- CAdES: ETSI EN 319 122-1 V1.3.1 (2023-06), current published reference at close-out.
- AdES creation/validation procedures: ETSI EN 319 102-1 V1.4.1 (2024-06), current published reference at close-out.
- Algorithm policy: ETSI TS 119 312 V2.2.1 (2026-12).
- Supporting specifications include ISO 32000-1/-2, RFC 5652, RFC 5280, RFC 8410/8419, RFC 9881/9882, RFC 10073/10082, RFC 3161, RFC 6960, and NIST FIPS 204/205.

ETSI's EN 319 102-1 V1.4.7 and EN 319 122-1 revision work are monitored as work items/drafts. They are not silently substituted for the current published references. Recheck standards status before implementation and release milestones.

## Phase 0 deliverables

- README describing purpose, scope, project status, design principles, and next stages.
- Approved architecture specification and profile/utilities design addendum.
- Standards reference inventory with exact published editions and draft monitoring notes.
- Master plan, roadmap, implementation checklist, and contributor instructions.
- Exact source/test tree and public package subpath design.
- PAdES profile model, Majik capability policy, and core utilities architecture.
- Platform interoperability strategy and test matrix.
- Pull request template and Stage 1 implementation plan.

## Explicitly deferred work

The following remain later implementation stages and must stay unchecked until their tests and evidence exist:

- Package scaffold, build configuration, public runtime API, provider implementations, and registry code.
- PDF parser/writer, incremental update engine, ByteRange and signature placeholder operations.
- ASN.1 DER/BER codec and CMS SignedData/SignerInfo implementation.
- PAdES B-B, B-T, B-LT, and B-LTA signing and validation.
- Timestamp, OCSP/CRL, DSS/VRI, archival renewal, and trust-provider operations.
- Composite key lifecycle and handlers in Majik Key / Majik Signature.
- Adobe, LibreOffice, DSS, and other application test runs for real Majik-generated or third-party PDFs.
- Security fuzzing, package release, CI, and conformance evidence.

## Phase 0 exit criteria

Phase 0 is accepted when the close-out PR is merged and the following are true:

1. The architecture and follow-up design PRs are merged and their statuses are approved.
2. Roadmap Stage 0 is marked Complete; Stage 1 remains Not started.
3. CHECKLIST.md marks design decisions complete while leaving implementation and validation work unchecked.
4. Standards and editions are pinned and draft-vs-published status is recorded.
5. The Stage 1 implementation plan is available for review before code work begins.
6. Repository status continues to state that no signing or validation implementation exists.

