# MajikPAdES Implementation Checklist

This checklist tracks implementation and conformance. A checked item must have a linked PR, test result, or validator evidence. Code authored in an open PR is tracked as implemented, while execution and conformance gates remain explicitly unchecked.

## Stage 0 — Architecture and repository

**Status: Complete (Phase 0 close-out PR #4 merged).** These checks confirm approved design artifacts only; they do not claim implementation or conformance.

- [x] Approve the architecture specification and low-level Majik integration approach (PR #1).
- [x] Confirm public low-level Majik Signature usage; exclude its native signed-payload/envelope API from PAdES (PR #1).
- [x] Consume published `@majikah/majik-key@1.5.0` and `@majikah/majik-signature@2.4.0`; remove duplicated PAdES key custody implementation by extending the public Signature adapter.
- [x] Confirm Majik Key owns key custody; MajikPAdES hybrid signing composes existing standalone key slots without changing either upstream package (PR #1; Phase 7 design).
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
- [x] Create the Stage 1 implementation plan; implementation remains governed by its separate acceptance gates (Phase 0 close-out).

**Close-out evidence:** [Phase 0 close-out record](docs/architecture/phase-0-closeout.md).

## Stage 1 — Protocol and adapter foundation

**Status: Source implementation merged in PR #5. Runtime verification and dependency-spike evidence remain open; Stage 1 is not yet Complete.**

- [x] Create ESM TypeScript package scaffold and strict NodeNext build/declaration configuration (PR #5).
- [x] Define public MajikPAdES facade (PR #5).
- [x] Define immutable MajikPAdESV1 protocol handler; unimplemented operations fail explicitly (PR #5).
- [x] Define immutable protocol registry and canonical supported profile descriptors (PR #5).
- [x] Define SignatureProvider, KeyProvider, CertificateProvider, TrustProvider, TsaProvider, PdfBackend, and Asn1Codec contracts (PR #5).
- [x] Implement public Majik Signature adapter without importing internal paths (PR #5).
- [x] Implement Majik Key adapter without caching private bytes; temporary operation copies are zeroized (PR #5).
- [x] Define standards AlgorithmIdentifier/OID and digest registries without duplicating Majik Key's key catalogue (PR #5).
- [x] Add fail-closed unknown-algorithm and exact unsupported-parameter behavior; experimental keys require explicit opt-in (PR #5).
- [x] Establish mandatory strong typing: reject explicit/inferred any, enforce noImplicitAny, and typecheck source plus tests (PR #5).
- [ ] Accept the LibPDF PDF backend through an executed incremental-update spike proving byte-for-byte prior-revision preservation and resource-limit behavior.
- [ ] Select ASN.1 codec through executed canonical-DER and bounded-BER test vectors.

### Stage 1 verification gate

The following checks were authored but have not been executed in the source-authoring environment:

- [x] Keep the npm lockfile committed and synchronized with package metadata (PR #5; updated for the required LibPDF direct dependency in PR #6).
- [ ] Run npm ci from a clean checkout and capture the resolved installation output.
- [ ] Run npm run type-safety and npm run typecheck; both now cover src/ and test/.
- [ ] Run npm test, including unit and adapter integration tests.
- [ ] Run npm run build and inspect generated declarations.
- [ ] Run npm run package:smoke for root, ./profiles, ./utils, ./asn1, ./pdf, ./cms, and ./adapters/libpdf-core exports.
- [ ] Run npm run check as the aggregate strong-typing, typecheck, test, and build gate.
- [ ] Execute the PDF backend spike and record fixture hashes/results.
- [ ] Execute the ASN.1 codec spike and record vector results/limits.

**Status evidence:** [Phase 1 implementation status](docs/architecture/phase-1-implementation-status.md) and [dependency decision record](docs/architecture/dependency-decisions.md). The authoring environment did not provide a runnable checkout with Node/npm, so no passing test/build claim is made.

## Stage 2 — PDF and CMS core

**Status: Core implementation merged in PR #6. Runtime, parser-hardening, independent-vector, and interoperability gates remain open; Stage 2 is not Complete.**

### Implemented in source (PR #6)

- [x] Add the first-party bounded DER encoder and bounded DER/BER decoder behind Asn1Codec, with canonical SET ordering and CMS-used primitive checks.
- [x] Add typed CMS ContentInfo, SignedData, SignerInfo, AlgorithmIdentifier and Attribute models with DER encode/decode.
- [x] Add one-SignerInfo PAdES structural enforcement and the mandatory contentType, messageDigest and signingCertificateV2 attribute structure.
- [x] Encode the CMS signed-attributes signature input as the universal DER SET while storing SignerInfo signedAttrs as the implicit [0] field.
- [x] Add strict two-segment ByteRange creation, validation, signed-byte extraction and fixed-size hexadecimal Contents embedding.
- [x] Add the LibPDF adapter for signature-field inspection/preparation, Contents placeholder reservation, and incremental updates.
- [x] Check that incremental output preserves the entire original PDF byte prefix and reject placeholder/ByteRange mismatches.
- [x] Read FieldMDP locks and DocMDP permissions; fail closed when a new signature field would modify a certified document or a locked field.
- [x] Add unit tests for DER/BER malformed inputs and limits, CMS round trips/attributes/signer-count policy, ByteRange gaps/overlap/empty segments, and prepared signing-input extraction.
- [x] Export root and dedicated package subpaths for ASN.1, PDF, CMS, and the LibPDF adapter.

### Still required before Stage 2 can be closed

- [ ] Run npm ci, npm run check, and npm run package:smoke on Node.js 22.12.0+; record the actual output.
- [ ] Add and execute version-pinned PDF fixtures covering unsigned, previously signed and multi-revision PDFs; verify each prior revision hash after append.
- [ ] Exercise the LibPDF adapter against the exact @libpdf/core@0.5.4 direct dependency, including actual ByteRange token offsets, fixed Contents sizing, xref/trailer correctness and package/runtime exports.
- [ ] Establish and record an accepted parser resource-risk mitigation: measure memory/time, test compressed-stream expansion and excessive object graphs, and use upstream limits, stronger isolation or a maintained fork where required. Current object-number/page checks occur after parsing; strict mode and the input-size cap do not bound all decompressed-stream or parser allocations.
- [ ] Test encrypted, malformed xref/trailer, oversized-object, form/widget, DocMDP and FieldMDP fixtures; document unsupported behavior.
- [ ] Add independent CMS/ASN.1 vectors and verify exact DER output against a second implementation.
- [ ] Validate algorithm-identifier parameters against the registry; current CMS structure validation preserves parameters but does not decide their algorithm-specific validity.
- [ ] Exercise malformed/adversarial PDF input and the full parser/write/inspect cycle; current tests cover pure PDF ByteRange helpers but not a real PDF parser/writer integration.
- [ ] Verify multi-revision signature inspection against PDFs produced by Adobe Acrobat/Reader, LibreOffice, or an independent validator.

### Stage 2 implementation limitations

The adapter is a foundation, not an end-to-end signing or verification workflow. It does not create the CMS signature value, parse/validate X.509 certificates, perform trust/revocation checks, verify the cryptographic signature over the ByteRange digest, or claim PAdES B-B conformance. Encrypted PDF signing is rejected. New fields are conservatively refused on documents carrying DocMDP certification because this adapter does not yet support filling a pre-existing empty signature field. The built-in ASN.1 codec focuses on the CMS/PAdES structures used here and is not a claim of complete semantic validation for every ASN.1 universal type.
## Stage 3 — PAdES B-B

**Status: B-B source implementation submitted in PR #7. Clean-install/runtime checks, real PDF fixtures, and independent-validator evidence remain open; Stage 3 is not Complete.**

### Implemented in source (PR #7)

- [x] Add a bounded DER X.509 provider that extracts signer public key, AlgorithmIdentifier, issuer Name, serial number, validity, BasicConstraints CA status, KeyUsage, and SubjectKeyIdentifier; reject unsupported critical extensions.
- [x] Bind CMS SignerIdentifier and signingCertificateV2 to the exact signer certificate included in SignedData.
- [x] Enforce signer certificate validity, signing KeyUsage, Majik Key lifecycle state, exact CMS/X.509 mapping, and certificate-to-key matching before PDF mutation.
- [x] Sign the universal DER SET encoding of contentType, messageDigest, and signingCertificateV2 through the supplied low-level SignatureProvider.
- [x] Use SHA-512 for Ed25519 CMS SignerInfo.digestAlgorithm and messageDigest as required by RFC 8419; keep signingCertificateV2's default certificate hash at SHA-256.
- [x] Verify the produced signature against the supplied certificate public key before embedding it.
- [x] Create detached CMS SignedData with exactly one SignerInfo and embed it through the incremental PdfBackend Contents placeholder.
- [x] Verify ByteRange digest, CMS structure, signer-certificate binding, exact signature AlgorithmIdentifier, and the signature value through an explicitly supplied verification provider.
- [x] Return separate PDF integrity, cryptographic signature, certificate-path, revocation, timestamp, profile-conformance, and later-revision statuses.
- [x] Add service tests for B-B signing/verification, signed-byte tampering, certificate/key mismatch, and refusal to claim B-T/B-LT/B-LTA.
- [x] Add a real DER Ed25519 certificate fixture and X.509 parser tests.

### Still required before Stage 3 can be closed

- [ ] Run `npm ci`, `npm run type-safety`, `npm run typecheck`, `npm test`, `npm run build`, `npm run package:smoke`, and `npm run check` on Node.js 22.12.0+; record actual output.
- [ ] Run the complete signing pipeline against real PDF fixtures through @libpdf/core; validate incremental xref/trailer chains, ByteRange offsets, Contents capacity, and preservation of prior revision hashes.
- [ ] Execute signing with a real Majik Key account, Majik Signature handler, and a certificate whose public key is derived from that same key.
- [ ] Verify Majik-generated B-B PDFs with version-pinned Adobe Acrobat/Reader, LibreOffice, DSS, and an independent validator implementing ETSI EN 319 142-1 V1.3.1.
- [ ] Verify third-party B-B PDFs in MajikPAdES using explicitly registered verification providers; test each algorithm that will be advertised.
- [ ] Record exact product/build, OS, PDF version, SubFilter, signature and digest OIDs/parameters, certificate profile, trust configuration, direction, and result in the interoperability matrix.
- [ ] Complete inherited Stage 2 parser-resource, real-PDF fixture, prior-revision preservation, and independent ASN.1/CMS vector gates.
- [ ] Capture security review results for malformed certificates, unsupported algorithms/parameters, duplicate CMS attributes, non-canonical DER, invalid signatures, and post-signature modifications.

### Stage 3 implementation limitations

- Stage 3 (PR #7) delivered the B-B source workflow. Stage 4 adds B-T trusted timestamps; B-LT revocation/DSS evidence and B-LTA archival timestamps remain separate future stages.
- Verification requires caller-supplied signature providers. RSA/ECDSA and other third-party algorithms are not implicitly enabled; external AlgorithmIdentifiers require an explicit caller policy.
- Certificate-path validation requires an injected TrustProvider, explicit trust anchors, and validation time. Embedded certificates are never trust anchors.
- Revocation is not evaluated in B-B. No trusted signing time or B-T claim is made.
- The default LibPDF backend still inherits the documented parser-internal decompression/allocation risk from Stage 2 until measured mitigation is accepted.
- This PR does not claim external Adobe, LibreOffice, DSS, or target-edition validator interoperability.

**Status evidence:** [Phase 3 implementation status](docs/architecture/phase-3-implementation-status.md) and [Stage 3 implementation plan](docs/superpowers/plans/2026-12-28-majik-pades-stage-3-implementation.md).

## Stage 4 — PAdES B-T

**Source status:** RFC 3161 signing and verification source, transport adapter, and regression tests were merged in [PR #8](https://github.com/Majikah/majik-pades/pull/8). Phase 4 remains open as an acceptance milestone until clean runtime checks, live TSA/credential validation, and independent-validator evidence are recorded.

### Implemented in source

- [x] Generate bounded DER RFC 3161 TimeStampReq values with a fresh cryptographic nonce, optional requested policy, validated MessageImprint, and certReq.
- [x] Parse TimeStampResp status and extract only successful TimeStampTokens.
- [x] Parse TSTInfo, including policy, messageImprint, serial, GeneralizedTime, Accuracy, nonce, TSA GeneralName, and extensions.
- [x] Bind the token MessageImprint to the raw CMS SignerInfo.signature octets, and verify the request nonce and requested policy.
- [x] Validate the token CMS content type, digestAlgorithms, signed contentType/messageDigest attributes, SigningCertificate/SigningCertificateV2 certificate binding, SignerIdentifier, and TSA signature.
- [x] Require a TSA certificate with critical exclusive id-kp-timeStamping EKU, compatible KeyUsage, validity at genTime, and an explicit TrustProvider/trust-anchor path.
- [x] Add the signature-time-stamp unsigned CMS attribute while preserving the single SignerInfo and existing incremental PDF Contents workflow.
- [x] Verify one or more signature-time-stamp attributes and report timestamp status separately from signer certificate trust and cryptographic signature status.
- [x] Add an HTTPS-first HTTP TSA transport with redirect refusal, media-type checks, bounded streamed responses, and explicit opt-in for insecure development HTTP.
- [x] Add bounded service timeout/retry handling. Malformed, denied, mismatched, or untrusted tokens fail closed; timeout and TSA/provider outages are not treated as valid time evidence.
- [x] Add unit coverage for request/response parsing, nonce/policy/imprint mismatches, signature verification, explicit TSA trust, HTTP transport limits, B-T signing/verification, and timeout behavior.

### Still required before Stage 4 can be closed

- [ ] Run `npm ci`, `npm run type-safety`, `npm run typecheck`, `npm test`, `npm run build`, `npm run package:smoke`, and `npm run check` on Node.js 22.12.0+; record actual output.
- [ ] Execute the authored retry-count/fresh-nonce regression test for transient TSA transport failures.
- [ ] Validate against a live RFC 3161 TSA using a real TSA certificate, certificate chain, and production trust policy.
- [ ] Run real LibPDF-backed B-T signing and verification fixtures; prove timestamp-token bytes fit the configured Contents reservation and prior PDF revisions remain byte-for-byte preserved.
- [ ] Verify B-T PDFs in both directions with exact-version Adobe Acrobat/Reader, LibreOffice, DSS, and an independent validator covering ETSI EN 319 142-1 V1.3.1. Record exact products, builds, OS, algorithms, profile, trust configuration, direction, and evidence.
- [ ] Close inherited Stage 2/3 runtime, parser-resource, real-PDF, real Majik credential, and independent ASN.1/CMS vector gates.

**Implementation evidence:** [Phase 4 implementation status](docs/architecture/phase-4-implementation-status.md), [Stage 4 implementation plan](docs/superpowers/plans/2026-12-28-majik-pades-stage-4-implementation.md), and [interoperability matrix](docs/architecture/interoperability-matrix.md).

## Stage 5 — PAdES B-LT

**Source status:** PAdES B-LT augmentation and verification source, PDF DSS persistence, and synthetic lifecycle tests are implemented in [PR #9](https://github.com/Majikah/majik-pades/pull/9). Phase 5 remains open as an acceptance milestone until runtime, real-PKI, real-PDF, and independent-validator evidence is recorded.

### Implemented in source

- [x] Require a valid PAdES B-T base, a single SignerInfo, a signer SigningCertificateV2 binding, and one or more signature-time-stamp tokens before B-LT augmentation.
- [x] Extract the signer certificate and each TSA certificate from the CMS signature and RFC 3161 token; use the trusted timestamp generation time for path and revocation evaluation.
- [x] Add an explicit `PAdESValidationMaterialProvider` boundary for candidate intermediate certificates, OCSP responses, and CRLs. No implicit AIA/CRLDP network fetch or ambient trust discovery is performed by the core.
- [x] Require injected signer and TSA `TrustProvider` implementations to validate the certificate path and all applicable status evidence. B-LT requires an explicit `revocationStatus: "good"`; revoked is invalid and unknown/unavailable/not-evaluated remains indeterminate or fails augmentation.
- [x] Require candidate certificates, OCSPResponse values, and CertificateList values to be bounded, well-formed DER SEQUENCE objects before trust evaluation or PDF persistence.
- [x] Collect the validated path certificates that are not already carried in the signer CMS or timestamp token, including the trust anchor when returned as part of the validated path.
- [x] Append DSS `/Certs`, `/OCSPs`, and `/CRLs` arrays using indirect streams, content-based deduplication, size limits, and incremental serialization that preserves the original document prefix.
- [x] Declare the ETSI ESIC PDF 1.7 extension at level 1. Use native PDF 2.0 DSS structures without a PAdES extension declaration.
- [x] Avoid VRI in PDF 1.7. For PDF 2.0, add optional signature-specific VRI references that are also present in the document-wide DSS arrays; derive the key from the complete serialized hexadecimal Contents string.
- [x] Read back DSS/VRI content and validate indirect references, stream bounds, and VRI-to-DSS membership before reporting profile status.
- [x] Verify B-LT using embedded DSS path certificates plus caller-supplied trust anchors; providers must re-evaluate certificate status at the relevant trusted time. Provider outages and incomplete evidence never become valid.
- [x] Return separate PDF integrity, cryptographic signature, certificate path, revocation, timestamp, and B-LT profile-conformance outcomes.
- [x] Add B-LT profile evaluator tests, fail-closed backend tests, and a synthetic B-T-to-B-LT augmentation/verification lifecycle test.

### Still required before Stage 5 can be closed

- [ ] Run `npm ci`, `npm run type-safety`, `npm run typecheck`, `npm test`, `npm run build`, `npm run package:smoke`, and `npm run check` on Node.js 22.12.0+; record actual output and resolve failures.
- [ ] Exercise real RFC 5280 CRLs and RFC 6960 OCSPResponse values, including revoked, unknown, stale, not-yet-valid, wrong-issuer, wrong-serial, wrong-scope, unauthorized-responder, invalid-signature, and unavailable-responder cases.
- [ ] Exercise live certificate discovery/retrieval with a production-hardened provider. Enforce URI allow-lists, redirect policy, timeouts, response-size limits, DNS/IP rebinding protection, and SSRF defenses in the provider.
- [ ] Run real LibPDF-backed B-LT augmentation and verification on PDF 1.7 and PDF 2.0 documents. Prove earlier signatures remain byte-for-byte valid and DSS changes are confined to append-only revisions.
- [ ] Test multiple signatures, multiple TSA tokens, pre-existing DSS/VRI entries, repeated augmentation/deduplication, and permitted certification/field-lock scenarios.
- [ ] Verify PDF 1.7 ESIC ExtensionLevel 1, PDF 2.0 native DSS, and PDF 2.0 VRI association with independent PDF tooling.
- [ ] Exercise real Majik Key credentials, registered Majik Signature handlers, real signer/TSA certificates, and a production PKI trust policy.
- [ ] Verify B-LT in both directions with exact-version Adobe Acrobat/Reader, LibreOffice, DSS, and an independent validator covering ETSI EN 319 142-1 V1.3.1. Record product/build, OS, PDF version, algorithm, trust policy, direction, and artifacts.
- [ ] Close inherited Stage 2 parser-resource, independent ASN.1/CMS vector, and Stage 3/4 real-PDF, credential, and live-TSA acceptance gates.

**Implementation evidence:** [Phase 5 implementation status](docs/architecture/phase-5-implementation-status.md), [Stage 5 implementation plan](docs/superpowers/plans/2026-12-28-majik-pades-stage-5-implementation.md), and [interoperability matrix](docs/architecture/interoperability-matrix.md).

## Stage 6 — PAdES B-LTA

**Status:** Source implementation is submitted for review. Clean runtime execution, real PDF/PKI evidence, and independent B-LTA validation remain open; Stage 6 is not release-closed.

### Implemented in source

- [x] Add a separate PDF `/DocTimeStamp` model and incremental backend preparation/embedding operations.
- [x] Write invisible document-timestamp fields with `/Type /DocTimeStamp`, `/SubFilter /ETSI.RFC3161`, and a bare RFC 3161 TimeStampToken in `/Contents`.
- [x] Cover the complete timestamp-containing PDF revision with ByteRange and verify the RFC 3161 messageImprint against the exact ByteRange bytes; preserve the B-T SignerInfo.signature behavior.
- [x] Validate the document-timestamp token, TSA signing certificate, signature, explicit trust path, and supplied revocation evidence.
- [x] Add B-T → B-LT → B-LTA archival, already-B-LT sealing, timestamp-sequence verification, and B-LTA renewal workflows.
- [x] Preserve and de-duplicate DSS content; require prior document-timestamp TSA path certificates and OCSP/CRL evidence to be persisted before a later timestamp seals the updated revision.
- [x] Add a shared B-LTA profile evaluator for B-LT prerequisites, `ETSI.CAdES.detached`, revision/generation-time ordering, and archival evidence completeness.
- [x] Apply PDF-version-aware PAdES extension declarations: ESIC ExtensionLevel 1 for PDF 1.7 document timestamps/DSS, ExtensionLevel 2 when `ETSI.CAdES.detached` is used, and no PAdES extension declaration for PDF 2.0.
- [x] Add unit tests for document-timestamp ByteRange imprint targeting, revocation-evidence forwarding, fail-closed backend behavior, and B-LTA profile decisions.
- [x] Export the new services, public types, and B-LTA evaluator; update the plan, implementation status, README, roadmap, and interoperability matrix.

### Still required before Stage 6 can be release-closed

- [ ] Run `npm ci`, `npm run type-safety`, `npm run typecheck`, `npm test`, `npm run build`, `npm run package:smoke`, and `npm run check` in a clean Node.js 22.12.0+ checkout.
- [ ] Exercise the actual LibPDF writer with real PDF 1.7/PDF 2.0 B-T → B-LT → B-LTA files, multiple signatures/timestamps, and repeated renewal.
- [ ] Verify exact timestamp revision coverage, VRI/DSS associations, and byte-for-byte preservation of all previously signed revisions.
- [ ] Test DocMDP/FieldMDP, encrypted/non-incremental, malformed, oversized, unsupported-version, and mixed-version incremental PDF cases.
- [ ] Exercise live TSA, certificate-path, OCSP, and CRL providers with valid, revoked, expired, stale, unknown, malformed, and unavailable evidence.
- [ ] Validate Majik-generated and third-party B-LTA PDFs with exact-version Adobe Acrobat/Reader, LibreOffice, and an ETSI-focused independent validator; record both creation and validation directions.
- [ ] Complete inherited parser resource-isolation and full PDF xref/`/Prev` validation gates from earlier stages.

No CI workflow is added in Phase 6. Authored unit tests are not represented as executed test results. See [Phase 6 implementation status](docs/architecture/phase-6-implementation-status.md), the [Stage 6 implementation plan](docs/superpowers/plans/2026-12-28-majik-pades-stage-6-implementation.md), and the [interoperability matrix](docs/architecture/interoperability-matrix.md).


## Stage 7 — Majik Key-backed Ed25519 + ML-DSA-65 hybrid PAdES

- [x] Define the exact profile tuple `[KeyId.ED25519, KeyId.ML_DSA_65]` using Majik Key's existing namespace.
- [x] Accept one Majik Key account and require both key slots before certificate parsing, PDF mutation, or private-key access.
- [x] Require an unlocked account and implemented signature algorithms from the public Majik Key registry.
- [x] Require two X.509 certificates, each bound to its matching standalone public key.
- [x] Create two serial incremental PDF signatures in fixed order: Ed25519, then ML-DSA-65.
- [x] Preserve exactly one CMS SignerInfo in each PDF signature, consistent with ETSI EN 319 142-1 V1.3.1.
- [x] Keep ML-DSA-65 blocked for ordinary standalone PAdES signing; scope B-B/B-T eligibility to the internal paired workflow.
- [x] Use SHA-512 and absent AlgorithmIdentifier parameters for ML-DSA-65 CMS per RFC 9882.
- [x] Add regression coverage for missing Ed25519 or ML-DSA-65 rejection before certificate, PDF, or private-key operations.
- [x] Add a positive integration-test path using a real Majik Key account and real Ed25519/ML-DSA-65 handlers with a deterministic multi-revision PDF test backend.
- [x] Add the single-SignerInfo `.45` RFC 10073 PAdES path using the dedicated Majik Key composite slot, Majik Signature composite handler, and exact certificate/SPKI match; retain `.39` and `.48` as recognition-only for PAdES signing.
- [x] Keep PAdES CMS/X.509 orchestration and ETSI eligibility in MajikPAdES while consuming the released Majik Key and Majik Signature public APIs.
- [ ] Run `npm run check` on Node.js 22.12+ and resolve every type-safety, typecheck, test, and build failure.
- [x] Add controlled integration coverage for one `.45` composite PAdES CMS SignerInfo using a real Majik Key composite account and handler; keep real CA/X.509, real-PDF and independent-validator checks open.
- [ ] Exercise complete two-signature Hybrid Standard signing and verification with a real unlocked Majik Key account, two matching certificates, and incremental PDF fixtures.
- [ ] Confirm each PDF signature's single SignerInfo and preservation of the preceding signed revision.
- [ ] Test failure paths: missing key, locked account, invalid certificate binding, wrong field/OID, tampered component, missing component, and unsupported handler.
- [ ] Test B-B and B-T, including independent timestamp policy and TSA evidence for each component.
- [ ] Validate ML-DSA-65 CMS semantics against RFC 9882 vectors and independent implementations.
- [ ] Validate generated and third-party PDFs with an independent PAdES validator; record exact version, ETSI edition, PDF version, algorithms, direction, and evidence.
- [x] Consume the published Majik Key 1.5.0 and Majik Signature 2.4.0 APIs for composite KeyIds, handlers, and account-scoped key custody (this PAdES integration PR).

**Closeout rule:** Stage 7 is not release-complete until `npm run check`, real-key/certificate/PDF integration tests, RFC 9882 vectors, and independent PAdES validator evidence have passed. The hybrid workflow is a two-signature orchestration profile, not an RFC composite algorithm or a new ETSI baseline level.

## Stage 8 — Security hardening and release readiness

### Security hardening source authored in the consolidated Phase 8 change

- [x] Define package-owned hard ceilings for PDF, ASN.1, CMS, utility, stream, DSS, certificate, PDF field, and TSA inputs.
- [x] Ensure caller-configured PDF and ASN.1 limits can be reduced but cannot exceed package maxima.
- [x] Bound Base64 decode, byte concatenation, async stream bytes, and stream chunk counts before final allocation.
- [x] Validate PDF field names, optional text, page indices, rectangle shape, coordinate magnitude, and accessor-free plain data records.
- [x] Validate prepared PDF revision metadata returned by the injected PDF backend before using its document bytes, offsets, or ByteRange.
- [x] Bound PDF DSS item counts and aggregate bytes; reject invalid or oversized DER evidence.
- [x] Bound CMS signer, attribute, certificate, revocation, and ASN.1 input collections.
- [x] Bound X.509 DER input and extension count; reject duplicate extension OIDs.
- [x] Enforce HTTP TSA endpoint policy, redirect rejection, content type/status checks, response byte/chunk limits, and timeout across fetch plus streamed body reads.
- [x] Enforce document timestamp input bounds and a service-owned timeout race for injected TSA providers.
- [x] Snapshot signer, certificate, key-reference, timestamp, trust, verification, and hybrid component inputs before asynchronous work; copy mutable byte arrays.
- [x] Freeze library-owned security-sensitive service, adapter, registry, protocol, and parser prototypes/constructors where monkey-patching is not an extension point.
- [x] Retain operation-scoped Majik Key private-key access and temporary-buffer zeroization.
- [x] Add deterministic adversarial tests for bounds, malformed data, accessors, sparse/empty stream chunks, prepared-PDF metadata, parser-limit escalation, TSA timeouts, and frozen prototypes.
- [x] Document the PDF parser allocation/decompression limitation and avoid unsupported security/interoperability claims.

### Verification and release evidence still required

- [ ] Run `npm run type-safety`, `npm run typecheck`, `npm test`, `npm run build`, and `npm run check` on Node.js 22.12.0+; resolve every failure.
- [ ] Run `npm run package:smoke` from a clean install and verify all public subpath exports and declarations.
- [ ] Review every public entry point and async provider boundary for validation before allocation, parsing, key access, provider invocation, and PDF mutation.
- [ ] Add and execute fuzz/property-based tests for ASN.1 DER/BER parsing, PDF object graphs and ByteRange handling, X.509 extensions, CMS structures, and RFC 3161 responses.
- [ ] Exercise real PDF 1.7/2.0 fixtures, including malformed, large, multi-revision, incremental, encrypted, compressed-stream, and adversarial object-graph cases.
- [ ] Obtain enforceable pre-allocation/decompression quotas from the PDF engine or approve an isolation strategy before claiming decompression-bomb resistance.
- [ ] Exercise real Majik Key accounts and certificates, hybrid Ed25519/ML-DSA-65 signing, incremental PDF revisions, and previous-revision byte preservation.
- [ ] Validate B-T/B-LT/B-LTA with live TSA, production trust anchors, TSA certificate purpose, OCSP/CRL freshness, revocation, and unavailable/stale evidence cases.
- [ ] Validate ML-DSA-65 CMS behavior against RFC 9882 vectors and an independent CMS implementation.
- [ ] Complete bidirectional, version-pinned testing against Adobe Acrobat/Reader, LibreOffice, and an independent validator implementing the target ETSI edition.
- [ ] Complete dependency/security review, license, package metadata, versioning, changelog, release notes, and vulnerability-reporting instructions.

**Phase 8 status:** Security-hardening source and targeted adversarial tests are authored, not executed. The package is not release-ready until all applicable gates above have dated evidence.
## Real-PDF E2E lifecycle and interoperability harness

**Source status:** Authored in the dedicated E2E PR branch. No execution result is claimed until the commands below are run.

- [x] Add a separate Vitest E2E configuration so real-PDF/PKI tests do not slow the default unit/integration suite.
- [x] Generate a fresh Majik Key account and create a real DER PKCS#10 CSR with proof of possession.
- [x] Use an ephemeral OpenSSL root CA to verify the CSR, issue an X.509 signer certificate, and validate the explicit path.
- [x] Sign the supplied `test/fixtures/sample.pdf` through the real LibPDF-backed PAdES facade and verify it through MajikPAdES.
- [x] Keep the PDF 1.4 fixture unchanged and prepare a test-local PDF 1.7 header copy for the currently supported signing backend.
- [x] Add adversarial cases for CSR proof-of-possession and subject tampering, malformed certificate DER, issuer-signature tampering with structurally readable DER, foreign key/certificate pairs, CA and KeyUsage misuse, unsupported verification providers, wrong trust roots, expiry, ByteRange and Contents tampering, signed-PDF truncation, duplicate fields, sequential signatures, and locked accounts.
- [x] Add a two-certificate Ed25519 + ML-DSA-65 hybrid PAdES lifecycle when local OpenSSL supports ML-DSA-65.
- [x] Add bidirectional pyHanko 0.37.0 Ed25519 interoperability scripts and a separately configurable local DSS REST comparison.
- [x] Keep CA private keys and issued artifacts in an ephemeral temporary directory and remove them after the suite.
- [ ] Run `npm run test:e2e` on Node.js 22.12.0+ with OpenSSL available; fix every failure and record the actual output.
- [ ] Install `test/e2e/interop/requirements.txt` and run `npm run test:e2e:interop`; record pyHanko version, OS, algorithm, profile, and both validation directions.
- [ ] Run against a locally configured DSS instance; record DSS version, policy, trust configuration, and per-signature cryptographic results.
- [ ] Record the real ML-DSA-65 two-revision E2E result on an OpenSSL 3.5+ environment; do not infer independent ML-DSA interoperability from the Ed25519 pyHanko run.
- [ ] Keep Adobe Acrobat/Reader and LibreOffice bidirectional tests and exact-ETSI-edition conformance evidence as separate release gates.

## Release gate

A release must not claim a PAdES level unless every applicable normative requirement is covered by automated tests and independent validator evidence. A Majik-generated round trip alone is not sufficient.

## Implementation acceptance — profiles and algorithm capabilities

- [x] Export B-B, B-T, B-LT, and B-LTA from the canonical immutable profile module (PR #5).
- [x] Ensure profile descriptors and registry are immutable and backed by one canonical descriptor tuple (PR #5).
- [ ] Use the same edition-aware profile conformance engine from signing preflight, verification, inspection, and upgrade planning (deferred until PDF/CMS state exists).
- [x] Resolve candidate signing algorithms from Majik Key metadata ∩ Majik Signature handlers ∩ CMS/X.509 mapping ∩ certificate/key match ∩ pinned ETSI context (PR #5; runtime tests pending).
- [x] Reject unknown, non-signature, unimplemented, unmapped and unsupported-parameter identifiers; do not infer eligibility from a KeyId alone (PR #5).
- [x] Require explicit opt-in for experimental identifiers; implementation does not itself imply standards approval (PR #5).
- [x] Keep hybrid/composite support fail-closed; no composite mapping or arbitrary composition is exposed in Stage 1 (PR #5).
- [ ] Preserve exactly one SignerInfo per PAdES PDF signature (deferred until CMS/PDF signing implementation).

## Implementation acceptance — core utilities

- [x] Add focused utility modules under src/core/utils/ with one explicit index.ts barrel (PR #5).
- [x] Keep profile helpers delegated to the canonical profile module; do not duplicate profile descriptors (PR #5).
- [x] Keep initial utility operations deterministic and free of filesystem, network, key-store or signing effects (PR #5).
- [x] Keep key access, signing, HTTP/TSA/OCSP/CRL, filesystem access, and PDF revision writes outside utilities (PR #5).
- [ ] Add migration helpers that never rewrite signed PDF revisions and upgrade helpers that only produce plans (deferred until those domain services exist).
- [x] Author purity, non-mutation, malformed-input and export-resolution regression tests (PR #5; execution pending).
- [x] Export ./profiles from dist/core/pades/profiles and ./utils from dist/core/utils/index with matching declaration targets (PR #5; package smoke pending).

## Public API, FileLike, and DRY consolidation

**Source status:** Implemented in the API simplification branch for review. This does not close the independent runtime, security, or interoperability gates.

- [x] Expose static and instance MajikPAdES.sign() / verify() facade methods.
- [x] Accept the exact Majik Signature FileLike input type and normalize inputs into bounded, detached bytes.
- [x] Accept an unlocked MajikKey account directly for high-level signing; keep low-level PAdESSigner injection at the service boundary.
- [x] Resolve standard signing keys through Majik Key lifecycle status, Majik Signature handler registry, CMS/X.509 mapping, certificate/public-key binding, PAdES profile, and ETSI policy.
- [x] Reject locked accounts, unavailable/unsupported algorithms, invalid key/certificate pairing, and unsupported profile requests without fallback.
- [x] Accept MajikKey directly for the paired Ed25519 + ML-DSA-65 workflow; require both key slots and matching certificates.
- [x] Move repeated security-sensitive record/array readers, byte comparison, PDF Contents padding, and diagnostic formatting into shared src/core helpers.
- [x] Expand src/core/utils/index.ts with FileLike normalization, public option constructors, CMS/PDF payload delegates, CMS parsing/validation aliases, snapshot inspection, and pure upgrade planning.
- [x] Keep utility helpers delegating to canonical core-domain implementations; do not duplicate ASN.1/CMS/PDF/profile logic.
- [x] Add regression tests for FileLike inputs, option validation, direct MajikKey signing, locked-account rejection, and missing hybrid keys.
- [x] Generate DER/PEM PKCS#10 CSRs from unlocked Majik Key signature slots using proof of possession; request digitalSignature KeyUsage.
- [x] Add MajikPAdES.signerFromKey() to bind two CA-issued DER certificates to the account after checking algorithms, KeyUsage, and public-key correspondence.
- [x] Allow signHybrid() to accept either the account plus its certificates or a reusable ephemeral PAdESHybridSigner.
- [ ] Run npm run type-safety, npm run typecheck, npm test, npm run build, npm run package:smoke, and npm run check on the branch.
- [ ] Resolve every local execution failure and record exact command output.
- [ ] Run real-PDF incremental-signature tests and independent PAdES/PKI interoperability validation.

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
