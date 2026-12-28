# MajikPAdES Roadmap

The roadmap is capability-based, not date-based. A stage is complete only when its acceptance evidence is recorded in CHECKLIST.md and the interoperability matrix.

| Stage | Milestone | Outcome | Status |
|---|---|---|---|
| 0 | Architecture approval | Approved core/profile designs, Majik capability policy, pure utility boundaries, pinned standards map, source tree, interoperability strategy, repository docs, Stage 1 implementation plan | Complete |
| 1 | Protocol and adapter foundation | Package scaffold, versioned API, provider interfaces, Majik adapters, profile registry, capability resolver and pure utility exports | Source merged in PR #5; runtime checks and dependency evidence pending |
| 2 | PDF/CMS foundation | Bounded ASN.1/CMS core, strict ByteRange helpers and LibPDF-backed incremental PDF adapter | Source in PR #6; runtime, parser-hardening, independent-vector and PDF fixture gates pending |
| 3 | PAdES B-B | Baseline PDF signature creation and validation | Source merged in PR #7; runtime, real-PDF, and independent-validator evidence pending |
| 4 | PAdES B-T | RFC 3161 signature timestamp support | Source merged in PR #8; clean runtime, live-TSA, real-PDF, and independent-validator evidence pending |
| 5 | PAdES B-LT | DSS and long-term certificate/revocation evidence | Source implemented in PR #9; clean runtime, real-PKI/PDF, and independent-validator evidence pending |
| 6 | PAdES B-LTA | Archive document timestamps and renewal | Source implementation submitted for review; runtime, real-PKI/PDF, and independent-validator gates pending |
| 7 | Majik Key-backed Ed25519 + ML-DSA-65 hybrid PAdES | One account with both existing standalone key IDs; two serial, single-SignerInfo PAdES signatures | Source merged in PR #12; additional hybrid integration and verification changes merged in PR #13; runtime checks and independent validation pending |
| 8 | Security hardening and release | Bounded inputs, adversarial tests, parser/resource controls, immutable implementation surfaces, bidirectional interoperability evidence, and release review | Security-hardening source and targeted adversarial tests authored in the consolidated Phase 8 branch; runtime, parser-isolation, PKI/TSA, and independent-validator gates remain open |

## Stage 0 — Architecture approval

**Status: Complete (Phase 0 close-out PR #4 merged).**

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

**Implementation status:** Source implementation and regression tests merged in PR #5. Stage 1 remains open until the verification and dependency-selection gates below pass.

Delivered source:
- TypeScript ESM package scaffold, strict TypeScript configuration, declaration output, Vitest configuration and package export maps.
- Public MajikPAdES facade, version 1 handler shell and immutable protocol registry.
- Immutable B-B, B-T, B-LT and B-LTA profile descriptors and profile subpath.
- Signature, key, certificate, trust, TSA, PDF backend and ASN.1 codec contracts.
- Majik Signature low-level handler adapter and Majik Key custody adapter.
- Standards AlgorithmIdentifier and digest registries, exact parameter matching, and fail-closed capability resolver with experimental opt-in.
- Pure byte, Base64, bounded-stream and immutable constructor utilities exposed through ./utils.
- Unit and adapter integration regression tests.

Remaining acceptance gates:
- Run npm install, npm run typecheck, npm test, npm run build and npm run package:smoke in a real Node.js 22.12.0+ checkout; record results and fix failures.
- Execute the PDF incremental-update fixture spike and prove prior signed revisions remain byte-for-byte unchanged before selecting a backend.
- Execute the ASN.1 canonical-DER/bounded-BER vector spike before selecting a codec.
- Record exact selected versions, licenses, fixture hashes, outputs and rejected alternatives.

See [Phase 1 implementation status](docs/architecture/phase-1-implementation-status.md), [dependency decisions](docs/architecture/dependency-decisions.md), and the [Stage 1 implementation plan](docs/superpowers/plans/2026-12-28-majik-pades-stage-1-implementation.md). No PDF signing, verification, PAdES conformance or platform compatibility claim is made by this stage.

## Stage 2 — PDF and CMS foundation

**Implementation status:** Core source merged in PR #6. The stage remains open until clean installation, automated checks, real PDF integration fixtures, parser resource-limit acceptance and independent CMS/ASN.1 vectors pass.

Implemented in source:
- First-party bounded DER/BER codec behind Asn1Codec.
- Typed CMS ContentInfo, SignedData, SignerInfo, AlgorithmIdentifier and signed attributes.
- One-SignerInfo structural PAdES gate and signed-attribute DER SET encoding.
- Strict PDF ByteRange helpers and fixed-size Contents embedding.
- LibPDF incremental PDF adapter with strict parsing, original-prefix equality check, signature field inspection, DocMDP/FieldMDP metadata and fail-closed new-field preflight.
- Unit tests and root/subpath export assertions authored.

Remaining acceptance evidence:
- Run npm ci, npm run check and npm run package:smoke on Node.js 22.12.0+.
- Validate the pinned LibPDF 0.5.4 peer with real unsigned, signed and multi-revision fixtures; hash every pre-existing revision before/after append.
- Resolve or mitigate LibPDF parser resource controls; object/page caps are currently checked after parse and decompressed-stream budgets are not exposed by the public parser API.
- Test malformed, encrypted, form, DocMDP and FieldMDP PDF cases.
- Cross-check CMS/ASN.1 bytes against independent vectors and validate algorithm-identifier parameters.

See [Phase 2 implementation status](docs/architecture/phase-2-implementation-status.md), [Stage 2 implementation plan](docs/superpowers/plans/2026-12-28-majik-pades-stage-2-implementation.md), [dependency decisions](docs/architecture/dependency-decisions.md), and [PDF engine boundary](docs/architecture/pdf-engine-boundary.md). Phase 2 provides the PDF/CMS foundation; Phase 3 adds the B-B signing and verification source workflow, but neither stage has completed its runtime/security/interoperability acceptance gates.

## Cross-platform compatibility workstream

The [platform interoperability strategy](docs/architecture/platform-interoperability.md) is a cross-cutting requirement for Stages 2–8, not an optional final polish task. Add fixtures and record results as each capability is implemented.

Initial targets:
- Adobe Acrobat / Reader desktop for PAdES creation and validation.
- LibreOffice 26.2+ for PDF signing/export and validation.
- European Commission Digital Signature Service (DSS) 6.5.1 as an additional PAdES interoperability reference. Its docs cite ETSI EN 319 142-1 V1.2.1; also require an independent validator/conformance suite for target V1.3.1.
- Additional products such as Foxit PDF Reader/Editor and PDF-XChange Editor may be added after version-specific planning and testing.

For every supported profile and eligible Majik Key-backed algorithm, test both creation and validation directions, exact versions/builds, PDF version, SubFilter, algorithm OID/parameters, and incremental revision behavior. A platform's PAdES container support does not imply support for all cryptographic algorithms.

## Stage 3 — PAdES B-B

**Status: Source merged in PR #7. Stage 3 remains open until runtime, real-PDF, and independent-validator evidence is recorded.**

Implemented in source:
- Strict DER X.509 certificate inspection, signer metadata, KeyUsage, SubjectKeyIdentifier, and certificate public-key extraction.
- Certificate-to-Majik-Key matching and registered Majik Signature handler enforcement.
- Detached CMS SignedData with one SignerInfo, canonical signedAttrs signature input, contentType, messageDigest, and signingCertificateV2.
- Signature self-check against the signer certificate before the PDF is modified.
- Incremental PDF Contents embedding through the PdfBackend contract.
- B-B verification for ByteRange digest, CMS structure, exact certificate binding, signature algorithm/provider, and the cryptographic signature.
- Structured status reporting that keeps PDF integrity, cryptographic validity, certificate path, revocation, timestamp, profile conformance, and later revisions separate.

Still required:
- Clean install, type-safety, typecheck, tests, build, package smoke, and aggregate check on Node.js 22.12.0+.
- Real @libpdf/core fixtures for signing and verification, including prior-revision hash preservation and xref/trailer chain validation.
- Signing with a real Majik Key account, matching certificate, and Majik Signature handler.
- Bidirectional Adobe Acrobat/Reader, LibreOffice, DSS, and target-ETSI-edition validator evidence for every advertised algorithm.
- Completion of the separate Stage 2 parser-resource, independent ASN.1/CMS vector, and real-PDF integration gates.

Implementation limitations:
- Stage 3 delivered B-B only. Stage 4 adds B-T; B-LT and B-LTA remain future stages.
- Verification requires explicit SignatureProvider instances. Third-party algorithms require an explicit additional-permitted-algorithm policy.
- Trust validation requires an injected TrustProvider, explicit trust anchors, and validation time. Embedded certificates are never trust anchors.
- B-B does not establish revocation status or trusted time.
- No external interoperability or PAdES conformance claim is made by the source implementation alone.

See [Phase 3 implementation status](docs/architecture/phase-3-implementation-status.md), [Stage 3 implementation plan](docs/superpowers/plans/2026-12-28-majik-pades-stage-3-implementation.md), and [interoperability matrix](docs/architecture/interoperability-matrix.md).

## Stage 4 — PAdES B-T

**Status:** RFC 3161 B-T signing and verification source, HTTP transport, and regression tests are submitted in [PR #8](https://github.com/Majikah/majik-pades/pull/8). Stage 4 remains open pending clean runtime execution, live TSA/credential validation, real PDF fixtures, and independent-validator evidence.

Implemented in source:
- DER TimeStampReq creation with bounded digest/MessageImprint, fresh nonce, optional policy, and certReq.
- TimeStampResp status parsing and strict TSTInfo parsing, including nonce, policy, imprint, time, Accuracy, TSA name, and extensions.
- Token validation for CMS signed content, TSA SignerInfo, SigningCertificate/SigningCertificateV2, SignerIdentifier, TSA signature, and raw SignerInfo.signature imprint.
- TSA certificate purpose checks for critical exclusive id-kp-timeStamping EKU, KeyUsage, and validity at genTime.
- Explicit TrustProvider and trust-anchor validation at genTime; embedded TSA certificates are never trust anchors.
- Signature-time-stamp unsigned CMS attribute creation and verification for one or more tokens.
- HTTPS-first bounded HTTP TSA transport, redirect rejection, media-type validation, streamed response limits, hard timeout, and bounded transient transport retries.
- Service-level and token-level regression tests, including B-T signing/verification and fail-closed timeout/trust handling.

Remaining acceptance evidence:
- Run clean install, type-safety, typecheck, tests, build, package smoke, and aggregate check on Node.js 22.12.0+.
- Execute the authored retry-count/fresh-nonce regression test; runtime results remain pending.
- Validate against a live TSA and real TSA certificate chain under an explicit production trust policy.
- Run real LibPDF-backed B-T fixtures and validate timestamp Contents reservation, incremental xref/trailer behavior, ByteRange, and prior-revision hash preservation.
- Run bidirectional B-T tests against exact-version Adobe Acrobat/Reader, LibreOffice, DSS, and an independent validator implementing ETSI EN 319 142-1 V1.3.1.

See [Phase 4 implementation status](docs/architecture/phase-4-implementation-status.md), [Stage 4 implementation plan](docs/superpowers/plans/2026-12-28-majik-pades-stage-4-implementation.md), and the [interoperability matrix](docs/architecture/interoperability-matrix.md).

## Stage 5 — PAdES B-LT

**Source status:** Implemented in [PR #9](https://github.com/Majikah/majik-pades/pull/9). The implementation provides an explicit validation-material acquisition boundary, strict trust/revocation result handling, incremental PDF DSS persistence, optional PDF 2.0 VRI, and B-LT verification. Stage 5 remains open until clean package execution and independent real-PDF/PKI evidence are recorded.

- Require a valid B-T signature and its trusted timestamp before treating the document as eligible for B-LT augmentation.
- Collect the signer and TSA path material at trusted time through a caller-configured provider; validate certificate paths, OCSP responder authorization, revocation coverage, freshness, and status through injected trust providers.
- Require an explicit `good` revocation result for every relevant signer and TSA path. Unknown, stale, unavailable, unsupported, or unprocessed evidence cannot produce a valid B-LT result.
- Store only path certificates not already carried in CMS/TimeStampToken, plus the CRL/OCSP evidence used for validation, as bounded DER values in indirect DSS streams.
- Append DSS data in a new incremental PDF revision. Preserve existing DSS entries and earlier signed bytes; deduplicate identical validation objects.
- For PDF 1.7, declare the ETSI ESIC extension at ExtensionLevel 1 and do not generate VRI. For PDF 2.0, use native DSS and optionally associate per-signature VRI arrays with the document-wide DSS streams.
- Read back and revalidate persisted DSS/VRI structures, then report B-LT status independently from base cryptographic integrity, timestamp, certificate path, and revocation.

**Acceptance evidence still pending:** clean install/type-safety/typecheck/tests/build/package smoke; live CRL/OCSP and production trust validation; real Majik credentials and LibPDF-backed PDF 1.7/PDF 2.0 fixtures; multi-signature/multi-revision cases; and bidirectional exact-version Adobe/LibreOffice/DSS/ETSI V1.3.1 validation.

See [Phase 5 implementation status](docs/architecture/phase-5-implementation-status.md), the [Stage 5 implementation plan](docs/superpowers/plans/2026-12-28-majik-pades-stage-5-implementation.md), and the [interoperability matrix](docs/architecture/interoperability-matrix.md).

## Stage 6 — PAdES B-LTA

**Source status:** Implemented in the Phase 6 pull request. Release/conformance acceptance remains open.

- [x] Add distinct PDF `/DocTimeStamp` creation and inspection with `ETSI.RFC3161`.
- [x] Bind each RFC 3161 messageImprint to the complete ByteRange of its own timestamp-containing revision.
- [x] Add B-T archival upgrade, already-B-LT sealing, ordered document-timestamp verification, and archival renewal.
- [x] Preserve prior timestamp-authority path certificates and OCSP/CRL evidence in DSS before applying the next timestamp.
- [x] Add shared B-LTA profile evaluation for B-LT prerequisites, SubFilter, revision/time ordering, and embedded evidence.
- [x] Apply PDF 1.7 ESIC ExtensionLevel 1/2 where applicable, and avoid PAdES extension declarations in PDF 2.0.
- [ ] Complete clean package checks and runtime tests on Node.js 22.12.0+.
- [ ] Exercise real PDF 1.7/PDF 2.0 documents, multiple signers/timestamps, repeated renewal, and previous-revision byte preservation.
- [ ] Validate live TSA, trust path, OCSP/CRL, expiration, revocation, stale/unknown evidence, and mixed-version revisions.
- [ ] Record bidirectional results for exact Adobe Acrobat/Reader, LibreOffice, and ETSI-focused independent-validator builds.

See [Phase 6 implementation status](docs/architecture/phase-6-implementation-status.md), the [Stage 6 implementation plan](docs/superpowers/plans/2026-12-28-majik-pades-stage-6-implementation.md), and the [interoperability matrix](docs/architecture/interoperability-matrix.md).


## Stage 7 — Majik Key-backed hybrid PAdES

**Source status:** In addition to the existing two-revision Hybrid Standard workflow over standalone `KeyId.ED25519` and `KeyId.ML_DSA_65`, this integration branch adds the RFC 10073 `.45` single-composite signing path against published Key 1.5.0 and Signature 2.4.0. It accepts one unlocked Majik Key account containing both keys, two matching X.509 certificates, and two separate PAdES signature fields.

- The profile constant is `SIGNATURE_PROFILE_PADES_ED25519_MLDSA65 = [KeyId.ED25519, KeyId.ML_DSA_65]`.
- The service checks both key slots and their Majik Key registry status before certificate or PDF operations. Missing-key and locked-account states fail closed.
- The workflow produces two ordinary PDF signatures in separate incremental revisions: Ed25519 first, ML-DSA-65 second. Each CMS SignedData contains exactly one SignerInfo and has its own certificate.
- Each certificate must bind the corresponding standalone public key. A single SPKI does not represent both standalone algorithms.
- Both components must use the same supported PAdES B-B or B-T baseline level and different field names. The final result is valid only when both signatures verify.
- ML-DSA-65 is permitted only inside this internal paired workflow; ordinary standalone ML-DSA-65 signing remains blocked. CMS uses SHA-512 and absent AlgorithmIdentifier parameters as specified by RFC 9882.
- The `.45` ML-DSA-65 + ECDSA P-256 RFC 10073 composite is a separate single-`SignerInfo` PAdES signing algorithm; `.39` and `.48` remain recognition-only. It does not change the existing two-revision Hybrid Standard profile.
- This integration consumes the published `@majikah/majik-key@1.5.0` and `@majikah/majik-signature@2.4.0` packages; PAdES retains CMS/X.509 and profile-eligibility policy.
- Run `npm run check`, real-account/certificate/PDF integration tests, RFC 9882 vectors, and independent PAdES validation before release closure.

The two-key profile is MajikPAdES orchestration over existing standalone algorithms. It is not an RFC 10073 composite algorithm and does not define a new ETSI baseline level.

## Stage 8 — Interoperability and release

- Test generated and third-party PDFs in both directions against named application versions: Acrobat/Reader, LibreOffice, and the independent reference validator.
- Add adversarial corpus and parser fuzzing.
- Verify large-file behavior and memory limits.
- Review trust-policy defaults, logs, errors, and private-key handling.
- Finalize package docs, versioning, and release notes.

## Real-PDF E2E lifecycle and interoperability harness

**Source status:** Added in the dedicated E2E branch; execution and independent-validator evidence remain pending.

- `npm run test:e2e` runs the real LibPDF-backed Majik Key → DER PKCS#10 CSR → ephemeral OpenSSL CA certificate → PDF signing → verification lifecycle using `test/fixtures/sample.pdf`.
- `npm run test:e2e:interop` additionally runs pyHanko 0.37.0 in both directions: it validates Majik-created PAdES output and creates a separate PAdES-B-B document that MajikPAdES validates.
- Set `PADES_DSS_VALIDATION_URL` to opt into a local DSS REST validation endpoint. The suite never uploads the fixture to a public demo implicitly.
- The supplied fixture is PDF 1.4. Tests preserve it and create a local copy changing only the header declaration to PDF 1.7, which is the minimum version currently accepted by the signing backend.
- Adversarial cases cover CSR proof-of-possession and subject manipulation, certificate DER and issuer-signature tampering, account/key/certificate substitution, certificate purpose and trust failures, ByteRange/Contents mutations, signed-PDF truncation, duplicate fields, sequential signatures, and key-lock lifecycle boundaries.
- When OpenSSL exposes ML-DSA-65, the suite also creates a second CA-issued certificate and exercises the real two-revision Ed25519 + ML-DSA-65 hybrid workflow.

The authored harness is not a PAdES conformance result. Keep runtime, pyHanko/DSS execution, PDF parser resource-isolation, revocation/TSA, Adobe/LibreOffice, and exact-ETSI-edition release gates open until recorded.

## Change control

Changes to the order or acceptance criteria must be reflected in MASTERPLAN.md and CHECKLIST.md. New algorithms require standards references, explicit OIDs, parameter rules, test vectors, and independent validation evidence before they can be marked supported.

## Public API and DRY consolidation

The pre-release API-consolidation work keeps the existing protocol-versioned services and standards implementation while making the common entry point easier to use:

- MajikPAdES.sign(fileLike, unlockedMajikKey, options) selects an eligible account key and performs the required certificate/key and PAdES policy checks.
- MajikPAdES.verify(fileLike, options) accepts the same Majik Signature FileLike representations.
- MajikPAdES.signHybrid(fileLike, unlockedMajikKey, options) takes the account directly, requires both Ed25519 and ML-DSA-65 slots, and keeps their certificates explicit.
- src/core/utils/index.ts is the only public utility barrel. Pure builders/parsers delegate to the canonical CMS/PDF/profile modules; shared input readers and other repeated helpers live under src/core.
- High-level helpers return detached, bounded byte inputs before any PDF parser or cryptographic provider receives them.

Certificate enrollment is a separate PKI lifecycle: an unlocked Majik Key slot signs a PKCS#10 CSR, a CA issues the X.509 certificate, and `MajikPAdES.signerFromKey()` verifies and binds the issued DER certificates back to the account. The CSR does not claim to set the CA issuer DN, serial, validity, signature, or trust chain. The resulting hybrid signer is an ephemeral handle; locking its Majik Key account prevents subsequent signing.

The implementation branch includes new unit and integration coverage, but those tests, package smoke, and the aggregate check must still be run locally before the change is considered verified. This consolidation does not change the profile acceptance matrix, claim PAdES conformance, or close the Phase 8 parser-isolation and independent-validator gates.

## Architecture references and implementation handoff

- [Phase 0 close-out record](docs/architecture/phase-0-closeout.md)
- [Phase 1 implementation status](docs/architecture/phase-1-implementation-status.md)
- [Phase 2 implementation status](docs/architecture/phase-2-implementation-status.md)
- [Dependency decisions](docs/architecture/dependency-decisions.md)
- [Approved architecture](docs/superpowers/specs/2026-12-28-majik-pades-design.md)
- [Approved profiles and utilities design](docs/superpowers/specs/2026-12-28-majik-pades-profiles-and-utils-design.md)
- [PAdES profile and algorithm policy](docs/architecture/profile-model-and-algorithm-policy.md)
- [Core utilities architecture](docs/architecture/core-utils.md)
- [Cross-platform interoperability strategy](docs/architecture/platform-interoperability.md)
- [Stage 1 implementation plan](docs/superpowers/plans/2026-12-28-majik-pades-stage-1-implementation.md)
- [Stage 2 implementation plan](docs/superpowers/plans/2026-12-28-majik-pades-stage-2-implementation.md)

Stage 0 is the approved architecture baseline. Phase 1 source merged in PR #5; verification remains pending. Stage 2 source merged in PR #6; its runtime, parser-hardening and independent-vector evidence remain pending. No conformance claim is implied.

## Phase 8 — Security hardening and release status

The consolidated Phase 8 work introduces package-owned ceilings for PDF, ASN.1, CMS, utility, stream, DSS, certificate, field metadata, and TSA inputs; strict option/data-record snapshots; bounded collections; prepared-PDF backend-output validation; X.509 extension limits; transport deadlines; service-level document timestamp timeouts; and prototype/constructor freezing for library-owned implementation classes.

Targeted adversarial regression tests are authored for oversized and malformed inputs, accessor/property injection, sparse and empty-chunk streams, PDF metadata/limit escalation, X.509 limit escalation, stalled TSA fetch/body streams, and frozen prototypes. These tests have not yet been executed.

**Known limitation:** The currently used public LibPDF API exposes no pre-allocation object, decompression-ratio, decoded-stream allocation, or parser-memory quotas. A PDF input-byte ceiling plus post-parse page/object checks reduces exposure but does not guarantee resistance to every decompression/allocation bomb. Do not claim complete parser isolation until an upstream quota API or approved process/worker isolation strategy exists.

Phase 8 remains open until clean Node.js 22.12+ checks and package smoke, fuzz/property testing, real PDF/PKI/TSA fixtures, RFC 9882 vector validation, bidirectional application tests, independent PAdES validator evidence, and final package/security review are recorded.