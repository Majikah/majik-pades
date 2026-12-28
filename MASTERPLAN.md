# MajikPAdES Master Plan

**Project stage:** Phases 0–7 source implementations merged; runtime, real PKI/PDF, parser-security, and independent-validator evidence remain pending. The pre-release account-first API and DRY utility consolidation is under review.  
**Design specification:** docs/superpowers/specs/2026-12-28-majik-pades-design.md

## Mission

Build a standards-compliant PDF signing and verification library that uses Majik's algorithm-agile cryptographic engine and key management while producing ordinary PDF/CMS/PAdES artifacts understood by independent validators.

MajikPAdES is an interoperability layer, not a replacement for Majik Signature.

## Core architecture decisions

| Area | Decision |
|---|---|
| Cryptographic source | Reuse public low-level APIs from @majikah/majik-signature |
| Algorithm source of truth | Majik Key KEY_ALGORITHMS, intersected with Majik Signature's public handler registry and CMS/X.509 + ETSI policy gates; no duplicate MajikPAdES algorithm catalogue |
| PAdES profiles | Immutable ETSI document-conformance descriptors in src/core/pades/profiles.ts; distinct from cryptographic algorithm presets |
| Profile evaluation | One shared edition-aware conformance engine for signing preflight, verification, inspection, and upgrade planning |
| Utility facade | Pure convenience functions in src/core/utils/index.ts, delegating to canonical src/core domain implementations |
| Platform interoperability | Bidirectional, version-pinned testing with Adobe Acrobat/Reader, LibreOffice, and an independent ETSI-focused validator; separately measure container, algorithm, and profile compatibility |
| Key custody | Reuse @majikah/majik-key; high-level facade accepts the unlocked MajikKey account directly |
| High-level facade | MajikPAdES.sign(FileLike, MajikKey, options) and verify(FileLike, options); low-level service contracts remain available for custom providers |
| File inputs | Reuse Majik Signature's exact FileLike type and normalize to bounded detached bytes before PDF/PKI work |
| Signing payload | PDF ByteRange digest placed into CMS signed attributes; sign the DER signed-attributes SET |
| Native Majik payload | Never use it as the PAdES signing input |
| PDF signature encoding | ISO 32000 signature dictionary with DER CMS/CAdES SignedData |
| Primary SubFilter | ETSI.CAdES.detached |
| Baseline | ETSI EN 319 142-1 V1.3.1 (2026-11) |
| Cryptographic policy baseline | ETSI TS 119 312 V2.2.1 (2026-12) |
| Revision handling | Incremental PDF updates; preserve previous revisions |
| PAdES signer count | Exactly one SignerInfo per PDF signature |
| Multi-party document signing | Separate sequential PDF signatures/revisions |
| Hybrid signing | MajikPAdES orchestration over two existing standalone keys, emitted as separate serial PAdES signatures; both key slots and matching certificates are mandatory |
| Certificate issuance | Outside this package; consume certificates from MajikX509 or another PKI |
| Trust | Explicit trust policy/provider; embedded certificates are not trust anchors |
| Versioning | Majik protocol version, package SemVer, ETSI edition, and PDF version are tracked separately |

## Dependency strategy

Use @majikah/majik-signature and @majikah/majik-key through their public exports only. The current package manifest declares them as required runtime dependencies. They remain authoritative for cryptographic signing operations and key custody; MajikPAdES must not duplicate their algorithms or key lifecycle.

PDF parsing/incremental writing are behind the PdfBackend adapter. Stage 2 uses @libpdf/core@0.5.4 as an exact-version required direct runtime dependency for PDF parsing, object operations, AcroForm fields/widgets and incremental serialization; the adapter loads it lazily on first use. MajikPAdES owns ByteRange, Contents placeholder semantics, ASN.1, CMS, algorithm policy and all Majik signing operations. LibPDF support dependencies are not copied into MajikPAdES direct dependencies. The adapter remains a candidate until the incremental-update fixtures, parser resource controls and security checks pass. Independent ASN.1/CMS vectors are also pending. See docs/architecture/pdf-engine-boundary.md and docs/architecture/dependency-decisions.md.

## Release architecture

### Stage 0 — Architecture and repository foundation

**Status: Complete (Phase 0 close-out PR #4 merged).**

Accepted deliverables:
- Approved architecture and profile/utilities design specifications.
- Published standards inventory with exact editions and draft monitoring notes.
- Exact target source/test folder structure and package export design.
- Master plan, roadmap, checklist, README, PR template, and repository guidance.
- Majik Key / Majik Signature capability policy and fail-closed algorithm eligibility model.
- PAdES baseline profile registry/conformance design and DRY pure utility architecture.
- Bidirectional platform interoperability strategy and matrix.
- Stage 1 implementation plan.

See docs/architecture/phase-0-closeout.md for the accepted Phase 0 record.

### Stage 1 — Protocol and adapter foundation

**Status: Source merged in PR #5; test execution and dependency evidence remain pending.**

Implemented:
- TypeScript ESM package scaffold, strict TypeScript configuration, declaration output, Vitest configuration and root/subpath exports.
- MajikPAdES facade, version 1 handler shell and immutable protocol registry.
- Immutable B-B, B-T, B-LT and B-LTA profile descriptors and profile subpath.
- Signature, key, certificate, trust, TSA, PDF backend and ASN.1 codec contracts.
- Public Majik Signature handler adapter and Majik Key custody adapter.
- Standards AlgorithmIdentifier and digest registries, exact parameter matching, and fail-closed capability resolver with experimental opt-in.
- Pure byte, Base64, bounded-stream and immutable constructor utilities.
- Unit and adapter integration regression tests authored.

Remaining:
- Run installation, typecheck, unit/integration tests, build and package smoke tests in a real Node.js 22.12.0+ checkout; record and fix failures.
- Execute the PDF incremental-update spike and prove byte-for-byte preservation of prior signed revisions before selecting a backend.
- Execute the ASN.1 canonical-DER and bounded-BER spike before selecting a codec.
- Record exact candidate versions, licenses, test output, fixture hashes and rejected alternatives.

See docs/architecture/phase-1-implementation-status.md, docs/architecture/dependency-decisions.md and the Stage 1 implementation plan. The source-authoring environment has not executed the clean install/typecheck/test/build/package smoke gates, so no build/test success is claimed.

### Stage 2 — PDF and CMS foundation

**Status: Core source merged in PR #6. Stage 2 remains open until its verification and security acceptance gates pass.**

Implemented in source:
- First-party bounded DER/BER codec, with CMS-focused canonical encoding/decoding.
- Typed CMS ContentInfo, SignedData, SignerInfo, AlgorithmIdentifier and signed-attribute structures.
- One-SignerInfo PAdES structural validation.
- Strict PDF ByteRange creation/validation, signed-byte extraction and fixed Contents embedding.
- LibPDF adapter for signature fields, signature dictionaries, incremental revision preparation and DocMDP/FieldMDP metadata.
- Original PDF byte-prefix preservation check, resource options, package exports and unit tests.

Remaining:
- Execute npm ci, npm run check and npm run package:smoke on the supported Node runtime.
- Prove the adapter against pinned real PDF fixtures, including multiple signatures/revisions and prior-revision hashes.
- Resolve parser-internal allocation limits; current object/page count checks happen after parser execution.
- Exercise malformed/encrypted/form/DocMDP/FieldMDP cases.
- Verify CMS/ASN.1 output against independent vectors and validate algorithm parameters.
- Record limitations and acceptance results in the Phase 2 status report.

See docs/architecture/phase-2-implementation-status.md, docs/superpowers/plans/2026-12-28-majik-pades-stage-2-implementation.md and docs/architecture/dependency-decisions.md. This stage does not implement cryptographic signature verification, certificate trust, or a complete PAdES B-B signing workflow.

### Stage 3 — PAdES B-B

**Status: B-B signing and verification source submitted in PR #7. Runtime and independent conformance evidence remain open.**

Implemented in source:
- Strict DER X.509 certificate parsing and signer metadata extraction.
- Signer certificate binding through issuer-and-serial SignerIdentifier and signingCertificateV2.
- Registered Majik Key / Majik Signature algorithm eligibility and signer key matching.
- Detached CMS SignedData using the ETSI.CAdES.detached SubFilter, mandatory PAdES signed attributes, and exactly one SignerInfo.
- ByteRange digest computation, low-level Majik Signature signing of the DER universal SET, signature self-verification, and incremental PDF Contents embedding.
- B-B verification for CMS structure, ByteRange messageDigest, signer certificate binding, and the caller-selected signature provider.
- Separate trust and validation report dimensions; no implicit trust in embedded certificates.

Acceptance still required:
- Execute clean installation, type-safety/typecheck, tests, build, package smoke, and aggregate checks.
- Run real LibPDF signing/verification fixtures and prove prior-revision preservation, xref/trailer chain correctness, and ByteRange offsets.
- Exercise the full flow using real Majik Key credentials and a certificate derived from the same key.
- Verify in both directions against exact-version Adobe Acrobat/Reader, LibreOffice, DSS, and an independent validator for ETSI EN 319 142-1 V1.3.1.
- Test third-party verification providers and each advertised algorithm.
- Close the inherited Stage 2 parser-resource, PDF fixture, and independent ASN.1/CMS vector gates.

The Phase 3 B-B implementation does not include OCSP/CRL acquisition, DSS/VRI augmentation, or archival timestamps. Phase 4 adds RFC 3161 signature timestamps for B-T. Signer and TSA trust paths remain caller-policy-driven through injected TrustProviders and explicit trust anchors; timestamp-token validation evaluates TSA trust at genTime. B-B itself does not assert revocation or trusted time. No platform-interoperability or PAdES-conformance claim is made until independent evidence is recorded.

See [Phase 3 implementation status](docs/architecture/phase-3-implementation-status.md), [Stage 3 implementation plan](docs/superpowers/plans/2026-12-28-majik-pades-stage-3-implementation.md), and [interoperability matrix](docs/architecture/interoperability-matrix.md).

### Stage 4 — Trusted time (B-T)

**Implementation status:** RFC 3161 B-T signing and verification source and regression tests were merged in [PR #8](https://github.com/Majikah/majik-pades/pull/8). Stage 4 remains open pending clean runtime checks, live TSA/real credential validation, real PDF fixtures, and independent-validator evidence.

Delivered in source:
- RFC 3161 DER TimeStampReq construction, TimeStampResp status handling, and TSTInfo parsing.
- Fresh nonce, optional TSA policy, bounded digest/MessageImprint and strict response correlation.
- Timestamp-token CMS validation, including signed contentType/messageDigest, SigningCertificate/SigningCertificateV2, SignerIdentifier, and TSA signature verification.
- TSA certificate purpose enforcement: critical exclusive id-kp-timeStamping EKU, KeyUsage, and certificate validity at genTime.
- Caller-supplied TSA TrustProvider and explicit trust anchors; embedded TSA certificates are never anchors.
- CAdES signature-time-stamp unsigned attribute creation, B-T signing preflight, B-T verification, and separate timestamp/trust reporting.
- HTTPS-first bounded HTTP TSA transport with redirect refusal, response media-type/size checks, timeout, and bounded transient transport retries.
- Unit and service regression tests for token parsing/verification, policy/nonce/imprint handling, trust outages, transport bounds, B-T signing/verification, and timeout behavior.

Still required:
- Execute npm clean-install, strong typing, typecheck, tests, build, package smoke, and aggregate checks on Node.js 22.12.0+.
- Execute the authored retry-count/fresh-nonce regression test and exercise live TSA failure modes.
- Validate using real TSA certificates/chains, real Majik credentials, and real LibPDF-backed PDFs.
- Verify bidirectional B-T compatibility with version-pinned Adobe Acrobat/Reader, LibreOffice, DSS, and an independent validator for the target ETSI EN 319 142-1 V1.3.1 edition.
- Record exact algorithms, builds, OS, PDF profiles, trust inputs, directions, and evidence in the interoperability matrix.

See [Phase 4 implementation status](docs/architecture/phase-4-implementation-status.md) and the [Stage 4 implementation plan](docs/superpowers/plans/2026-12-28-majik-pades-stage-4-implementation.md).

### Stage 5 — Long-term validation (B-LT)

**Implementation status:** B-LT augmentation, DSS persistence, and B-LT verification source and synthetic regression tests are implemented in [PR #9](https://github.com/Majikah/majik-pades/pull/9). Phase 5 remains open until clean package checks, production PKI validation, real PDF fixtures, and independent interoperability evidence are recorded.

Delivered in source:
- B-LT eligibility requires a valid B-T base with document signature integrity and trusted timestamp established.
- Signer and every incorporated TSA certificate are resolved from their CMS/TimeStampToken SigningCertificateV2 bindings.
- An explicit validation-material provider supplies bounded DER candidate intermediates, OCSP responses, and CRLs. The core does not perform ambient AIA/CRLDP fetching.
- The signer and TSA TrustProviders validate certificate paths and the relevant revocation evidence at the trusted timestamp time. The result includes an explicit aggregate revocation status; only `good` can conform.
- The returned validated path determines which certificates are persisted. Leaf certificates already in CMS/TimeStampToken are not duplicated; path certificates and revocation values are placed in DSS.
- LibPDF appends indirect certificate/OCSP/CRL streams in an incremental revision, deduplicates values, preserves previous DSS entries, bounds DER values, and checks the original byte prefix.
- PDF 1.7 receives the ETSI ESIC ExtensionLevel 1 declaration and no VRI. PDF 2.0 uses native DSS and can include optional per-signature VRI arrays that point into the global DSS arrays.
- Read-back validates DSS stream references and VRI membership; the verification service restricts its certificate inputs to embedded DSS path certificates plus caller-supplied trust anchors.
- Separate status dimensions and diagnostics distinguish invalid evidence from incomplete/provider-indeterminate evidence.

Still required:
- Run clean install, type-safety, typecheck, full tests, build, package smoke, and aggregate check on Node.js 22.12.0+.
- Exercise actual OCSP/CRL signatures, responder authorization, freshness, serial/issuer/scope matching, revoked/unknown status, and provider outage behavior.
- Use a production-hardened acquisition provider with URI allow-lists, bounded network operations, DNS/IP protections, and SSRF defenses.
- Validate real signed PDFs and multiple-signature/multi-revision PDFs on both PDF 1.7 and PDF 2.0; prove historical signatures remain valid after DSS append.
- Exercise actual Majik Key/Signature credentials, signer/TSA chains, and external trust anchors.
- Verify B-LT in both directions against exact-version Acrobat/Reader, LibreOffice, DSS, and an independent ETSI EN 319 142-1 V1.3.1 validator. Capture exact version, build, OS, algorithms, trust policy, and output artifacts.

Security and architecture boundaries:
- Validation-material acquisition is explicitly injected and receives the signature snapshot and target certificate, not the full document. Network-enabled implementations are responsible for URI allow-lists, redirect policy, response caps, timeouts, DNS/IP rebinding controls, and SSRF protections.
- The core rejects non-DER or non-SEQUENCE validation objects. The TrustProvider remains responsible for semantic OCSP/CRL verification, responder authorization, path building, freshness, certificate scope, and the final revocation conclusion.
- Embedded certificates are never implicitly trusted. Trust anchors must be explicit; the full validated path must be returned by the TrustProvider.
- The PDF adapter currently accepts PDF 1.7 and PDF 2.0 for B-LT augmentation. Parser decompression/allocation hardening remains an inherited Stage 2 acceptance gate.

See [Phase 5 implementation status](docs/architecture/phase-5-implementation-status.md), the [Stage 5 implementation plan](docs/superpowers/plans/2026-12-28-majik-pades-stage-5-implementation.md), and the [interoperability matrix](docs/architecture/interoperability-matrix.md).

### Stage 6 — Archival validation (B-LTA)

**Source status:** The Phase 6 pull request implements the B-LTA document-timestamp and archival-renewal workflow. Runtime, production PKI, actual PDF fixture, and independent-validator acceptance gates remain open.

Implemented in source:
- Separate PDF `/DocTimeStamp` snapshot and incremental writer operations; bare RFC 3161 token embedding.
- ByteRange-based document timestamp imprint verification and explicit TSA signature/certificate/trust validation.
- B-T → B-LT → B-LTA archival, already-B-LT sealing, ordered timestamp verification, and archival renewal.
- DSS preservation and de-duplication, with prior timestamp-authority path and revocation evidence embedded before the next timestamp.
- Shared B-LTA evaluator for B-LT source signature prerequisites, required SubFilter, timestamp revision/generation-time order, and archival evidence completeness.
- PDF 1.7 ESIC extension handling and native PDF 2.0 handling without PAdES extension declarations.

Release gates still open:
- Clean type-safety, typecheck, unit test, build, package-smoke, and aggregate-check execution.
- Real PDF 1.7/PDF 2.0 multi-revision fixtures, repeated renewal, and preservation of prior signed bytes.
- Live TSA, certificate path, OCSP/CRL, expiry, revocation, stale and unknown-evidence scenarios.
- Independent B-LTA validator and exact-version Adobe/LibreOffice interoperability evidence.
- Full PDF xref/`/Prev` chain verification and parser resource isolation inherited from earlier stages.

See [Phase 6 implementation status](docs/architecture/phase-6-implementation-status.md) and [Stage 6 implementation plan](docs/superpowers/plans/2026-12-28-majik-pades-stage-6-implementation.md).

### Stage 7 — Majik Key-backed Ed25519 + ML-DSA-65 hybrid PAdES

The requested hybrid workflow uses one existing Majik Key account with the two standalone key slots `KeyId.ED25519` and `KeyId.ML_DSA_65`. The exact public profile tuple is `SIGNATURE_PROFILE_PADES_ED25519_MLDSA65`. It is a MajikPAdES orchestration profile, not an RFC 10073 composite algorithm or a new ETSI baseline profile.

The workflow is standards-shaped around the ETSI EN 319 142-1 V1.3.1 rule that each PDF signature contains one CMS SignerInfo. It therefore appends two ordinary PAdES signatures in separate incremental revisions:
1. Ed25519 with its own matching X.509 certificate.
2. ML-DSA-65 with its own matching X.509 certificate.

One certificate cannot contain both standalone public-key algorithms in one SubjectPublicKeyInfo. The caller supplies two certificates, each of which must pass the normal certificate-to-key binding check. Both signature operations must succeed and verification must locate the two distinct fields and validate the expected standalone OIDs. No single-component fallback is permitted.

Implementation boundaries:
- Majik Key remains the source of both permanent KeyId values, account key availability, registry status, and private-key custody. MajikPAdES checks that the supplied account has both keys and is unlocked before certificate parsing, PDF mutation, or secret access.
- Majik Signature remains the source of the standalone Ed25519 and ML-DSA-65 low-level handlers. MajikPAdES does not copy either cryptographic primitive.
- MajikPAdES owns the paired profile, preflight, certificate pairing, B-B/B-T policy, CMS/PDF workflow, incremental revisions, and combined verification.
- ML-DSA-65 remains blocked from ordinary standalone PAdES signing. A private policy scope enables it only for the paired hybrid workflow.
- CMS ML-DSA-65 uses OID 2.16.840.1.101.3.4.3.18, SHA-512 digest semantics, and absent AlgorithmIdentifier parameters per RFC 9882.
- RFC 10073 composite OIDs .39, .45 and .48 remain separate from this standalone pair. OID .45 (ML-DSA-65 + ECDSA P-256) retains its ETSI-recommended PAdES profile eligibility, but end-to-end signing remains blocked until matching dedicated Majik Key and Majik Signature support is released. The Ed25519 composites .39 and .48 remain recognition-only for algorithm-level PAdES signing.
- ETSI TS 119 312 V2.2.1 clause 6.4.1, Note 1, permits a PAdES protocol-level hybrid as two PDF signatures in separate fields and incremental revisions, with the later signature covering the earlier one. The Ed25519 + ML-DSA-65 profile uses this approach.

No changes or unpublished dependencies are required in Majik Key or Majik Signature. The earlier Majik Key PR #11 and Majik Signature PR #31 were closed unmerged.

Release gates:
- Run `npm run check` and resolve all type-safety, typecheck, test, and build failures.
- Exercise real unlocked Majik Key accounts containing both key slots, matching certificates, and actual incremental PDF revisions.
- Test both successful components and missing-key, locked-account, invalid-certificate, field/OID substitution, tampering, and partial-signature failure cases.
- Validate B-B and B-T flows, including timestamps for both component signatures where B-T is selected.
- Check CMS details against RFC 9882 test vectors and independent implementations.
- Record independent PAdES validator evidence with exact version, ETSI edition, PDF version, algorithm OIDs, direction, and result.

Phase 7 remains source-implemented but not release-closed until these gates are complete. A Majik-only round trip is not external interoperability evidence.

### Stage 8 — External interoperability and release hardening

Deliver:
- Bidirectional interoperability matrix with exact Adobe Acrobat/Reader, LibreOffice, and independent validator versions.
- Per-algorithm and per-profile application support evidence.
- Sequential-signature, incremental-save, timestamp, DSS, and trust-status validation across platforms.
- Adversarial PDF/CMS corpus.
- Streaming and large-file limits.
- Package/API documentation.
- Security and release review.

## Architectural guardrails

1. No proprietary Majik PDF SubFilter or private PAdES wire payload.
2. No direct use of Majik's high-level canonical-payload signing flow for PAdES.
3. No mutation of already signed PDF revisions.
4. No multiple SignerInfo entries within one PAdES PDF signature.
5. No arbitrary hybrid composition or private composite OIDs.
6. No reuse of standalone key material as a Composite ML-DSA key.
7. No trust decision based solely on an embedded certificate.
8. No unsupported-algorithm fallback.
9. No PAdES level claim without a complete normative conformance check.
10. No interoperability claim based solely on a Majik-to-Majik round trip.

## Target repository structure

The canonical file-by-file tree is in the design specification, section 15. At the top level the intended project is:

- .github/: pull request template.
- docs/architecture/: integration, hybrid, PDF revision, verification, profile policy, pure utilities, and interoperability guidance.
- docs/standards/: normative references.
- docs/superpowers/specs/: approved design.
- docs/superpowers/plans/: approved, task-by-task implementation plans created after design approval.
- src/protocol/: versioned public protocol handlers.
- src/core/: ASN.1, CMS, PDF, PAdES profile registry/conformance, crypto provider registry, certificate/trust evidence, timestamps, DSS, validation, streaming, security, and pure utility facade.
- src/adapters/: Majik Signature, Majik Key, X.509, TSA, and PDF backend adapters.
- test/: unit, integration, conformance, security, vectors, and fixtures.
- scripts/: security lint and package smoke checks.

## Completion criteria

The project is not considered PAdES-ready until supported profiles are validated with independent tools. Internal round-trip tests are necessary but not sufficient. Every release must publish the exact ETSI edition, PDF version, algorithms, PAdES levels, and third-party validators tested.

## Stage 1 implementation handoff

The first implementation milestone is documented in [the Stage 1 implementation plan](docs/superpowers/plans/2026-12-28-majik-pades-stage-1-implementation.md). Its source implementation merged in PR #5; runtime and dependency evidence gates remain open. The second milestone is documented in [the Stage 2 implementation plan](docs/superpowers/plans/2026-12-28-majik-pades-stage-2-implementation.md) and tracked in [the Phase 2 status report](docs/architecture/phase-2-implementation-status.md). Phase 2 adds PDF/CMS foundations but does not by itself complete signing, verification or conformance. The third milestone is documented in [the Stage 3 implementation plan](docs/superpowers/plans/2026-12-28-majik-pades-stage-3-implementation.md) and tracked in [the Phase 3 status report](docs/architecture/phase-3-implementation-status.md); it implements the B-B source workflow while leaving runtime and independent validation gates open.

## Cross-platform interoperability objective

MajikPAdES must target practical interoperability with major PDF signing and validation applications, not merely internal round trips. Adobe Acrobat/Reader and LibreOffice are the initial end-user platform targets; the European Commission DSS 6.5.1 is an additional interoperability reference. Its documentation currently references PAdES Part 1 V1.2.1, so it is not the sole conformance authority for the target V1.3.1 edition. See [the platform interoperability strategy](docs/architecture/platform-interoperability.md).

For every advertised profile and algorithm, test both directions: MajikPAdES-created PDFs validated by the application, and application-created PDFs validated by MajikPAdES. Track exact product/build, OS, PDF version, SubFilter, CMS/X.509 algorithm identifier and parameters, PAdES level, trust configuration, and result. Validate sequential signatures and incremental updates. Application support for ETSI.CAdES.detached is not proof that it supports every Majik Key algorithm.

## Profiles, algorithm capabilities, and shared utilities

The follow-up design is specified in [the profile and utilities design addendum](docs/superpowers/specs/2026-12-28-majik-pades-profiles-and-utils-design.md), with focused references in [profile and algorithm policy](docs/architecture/profile-model-and-algorithm-policy.md) and [core utilities](docs/architecture/core-utils.md).

PAdES B-B, B-T, B-LT, and B-LTA are immutable ETSI conformance profiles, not algorithm combinations. Their descriptors are owned once by src/core/pades/profiles.ts; a single conformance engine evaluates requirements for all public workflows when those workflows are implemented.

Majik Key owns the permanent key/algorithm namespace and lifecycle status. Majik Signature owns registered cryptographic handlers. MajikPAdES may enable an algorithm only when those public capabilities intersect with implemented CMS/X.509 mappings, matching certificate/key material, and the selected ETSI cryptographic policy. Stable algorithms are production defaults; experimental algorithms require explicit opt-in and must still pass every gate. No parallel supported-algorithm list is maintained.

The src/core/utils/index.ts barrel is a pure convenience layer over canonical domain modules. It does not own PDF/CMS/ASN.1 logic and cannot perform filesystem, network, key-store, signing, or TSA/OCSP/CRL operations. The package subpaths are ./profiles to dist/core/pades/profiles.js with declarations at dist/core/pades/profiles.d.ts, and ./utils to dist/core/utils/index.js with declarations at dist/core/utils/index.d.ts. The earlier planned top-level src/utils/ directory is superseded by the canonical src/core/utils/ tree.


## Public API and shared utility boundary

The common application entry point follows Majik Signature's static and instance facade convention. Standard signing accepts a FileLike input, an unlocked MajikKey account, and a request containing the end-entity certificate and PDF signature-field options. MajikPAdES chooses only a key that passes the Majik Key lifecycle registry, a matching Majik Signature handler, the CMS/X.509 mapping, certificate binding, the selected PAdES profile, and the applicable ETSI policy. No unsupported algorithm fallback is permitted.

The optional paired Ed25519 + ML-DSA-65 orchestration also accepts the MajikKey account directly. It requires both standalone slots and two matching certificates, and preserves the one-CMS-SignerInfo-per-PDF-signature model by appending two ordinary PAdES signatures in separate incremental revisions. It is not an RFC 10073 composite algorithm.

src/core/utils/index.ts is the only public utility barrel. Shared option constructors, byte/file normalization, parsers, payload delegates, inspection summaries, and upgrade planning call or re-export their canonical core-domain implementations. Shared untrusted-record readers and repeated validation primitives are owned under src/core/security, src/core/pdf, and src/core/utils. The utility layer does not perform key-store access, signing, trust discovery, network requests, or PDF revision mutation.

Migration helpers are introduced only when a concrete versioned configuration or unsigned request schema exists. They must never rewrite historical signed PDF bytes.
 
## Certificate enrollment and hybrid signer lifecycle

An unlocked Majik Key signature slot can sign a PKCS#10 certificate signing request (CSR) that carries the subject DN, SubjectPublicKeyInfo, and proof of possession. The CSR is a request, not an X.509 certificate. The issuing CA owns the issuer DN, serial number, validity interval, certificate extensions under its issuance policy, certificate signature, and trust chain. A requested digitalSignature KeyUsage is not a guarantee that the CA will grant it.

The PAdES facade exposes `createCertificateSigningRequest(account, { keyId, subject })` for DER/PEM CSR generation and `signerFromKey(account, { certificates })` for binding CA-issued Ed25519 and ML-DSA-65 certificates to the same account. The latter checks public-key algorithms, signing KeyUsage and exact account public-key correspondence. It returns an ephemeral `PAdESHybridSigner` handle that retains no private-key bytes; locking the underlying account prevents use.

Self-signed certificate generation is kept separate from CA issuance. A self-signed artifact is not a CA-issued identity, and relying parties must explicitly pin or trust it. The default flow uses CSR enrollment and CA-issued certificates.


## Real-PDF E2E lifecycle and independent validation harness

A separate test suite exercises a full Ed25519 certificate-enrollment and PAdES B-B lifecycle with a real LibPDF backend. It creates a fresh Majik Key account, generates a DER PKCS#10 request with proof of possession, uses an ephemeral OpenSSL CA to verify and issue the X.509 certificate, signs the repository's sample PDF fixture, and verifies the resulting PDF with explicit test trust inputs.

The suite includes negative tests for CSR proof-of-possession and subject tampering, certificate DER and issuer-signature tampering, signer/key substitution, CA and KeyUsage misuse, missing verification providers, untrusted/expired paths, ByteRange/Contents manipulation, signed-PDF truncation, duplicate fields, sequential signatures, and lock-state transitions. When OpenSSL exposes ML-DSA-65, it also issues a second certificate and exercises the two-revision Ed25519 + ML-DSA-65 hybrid PAdES flow. A separate opt-in pyHanko 0.37.0 runner tests Ed25519 PAdES in both directions; DSS can be enabled only with an explicitly configured local REST endpoint. The E2E CA material is temporary and is not installed as a system trust anchor.

The committed PDF fixture is PDF 1.4. Since the current signing backend accepts PDF 1.7 and PDF 2.0, the test creates a private copy that updates only the PDF header declaration to 1.7; the original fixture remains unchanged.

**Status:** Test source and runners are authored, not yet executed in a local Node.js/OpenSSL/Python/DSS environment. This is test infrastructure, not validator evidence or a conformance claim. The exact-version Adobe/LibreOffice matrix, live PKI/revocation/TSA tests, parser isolation, and independent ETSI-edition validation remain open.

## Phase 8 — Security hardening and release closure

The consolidated Phase 8 implementation hardens library-owned trust boundaries and records the remaining evidence needed before publication.

### Source hardening

- Package-owned hard ceilings cover PDF document bytes, pages, indirect objects, signatures, PDF Contents, ASN.1 bytes/depth/nodes, utility buffers, async stream chunks, general collection counts, PDF field metadata, DSS entries/aggregate bytes, X.509 certificate bytes, and TSA request/response/deadline settings.
- Caller-provided PDF and ASN.1 limits may narrow but cannot exceed package maxima.
- Signing and verification boundaries snapshot plain data records and reject accessor properties, unexpected own keys, and malformed/sparse arrays where those records enter security-sensitive operations.
- Caller-owned documents, certificates, nonces, trust material, key references, prepared PDF revisions, and verification options are copied before asynchronous work.
- PDF field metadata and prepared PDF backend output are validated before being passed to cryptographic operations or used for ByteRange/Contents offsets.
- CMS, X.509, DSS, utility, stream, and TSA inputs receive separate byte and collection-count budgets.
- Built-in HTTP TSA transport enforces HTTPS policy, rejects redirects, validates media type and status, bounds streamed bytes/chunks, and applies a deadline across fetch and body reads. Document timestamp orchestration also applies a service-owned timeout to injected TSA providers.
- Library-owned service, adapter, registry, protocol, and parser prototypes/constructors are frozen when runtime monkey-patching is not an extension point. External providers and dependency objects are not frozen or treated as sandboxed.
- Deterministic adversarial regression tests cover malformed/oversized inputs, accessor/property injection, sparse/empty chunks, prepared-PDF metadata, raised limits, hung TSA fetch/body reads, and prototype freezing.

### Resource ceilings

| Boundary | Package maximum |
|---|---:|
| PDF document / utility bytes | 64 MiB |
| PDF indirect objects / pages | 100,000 / 10,000 |
| PDF signatures and document timestamps | 256 |
| PDF signature Contents | 16 MiB |
| ASN.1 input/value bytes | 16 MiB |
| ASN.1 depth / nodes | 64 / 100,000 |
| General collection entries / async stream chunks | 4,096 / 65,536 |
| PDF field name / optional field text | 256 / 1,024 characters |
| PDF coordinate magnitude | 10,000,000 |
| DSS items per kind / aggregate bytes | 1,024 / 64 MiB |
| X.509 certificate / TSA request | 1 MiB / 1 MiB |
| TSA response / timeout maximum | 16 MiB / 120,000 ms |

These are upper bounds, not guarantees that a workload near a ceiling is inexpensive. Deployments should lower them where appropriate.

### Known parser limitation

The currently used public LibPDF API exposes no pre-allocation object-count, decompression-ratio, decoded-stream allocation, or parser-memory quotas to MajikPAdES. The library limits input PDF bytes and checks page/object counts after parsing; it bounds decoded DSS material after the parser returns it. These controls do not prove resistance to every decompression/allocation bomb. An upstream quota API or an approved process/worker isolation strategy is required before making that claim.

### Release closure

Phase 8 remains open until clean Node.js 22.12+ type-safety/typecheck/test/build/aggregate checks, package smoke, fuzz/property tests, real PDF and PKI/TSA fixtures, RFC 9882 vectors, bidirectional platform tests, independent ETSI PAdES validator evidence, dependency/security review, and release documentation have been completed and recorded. Internal round trips or authored-but-unrun tests do not satisfy these gates.