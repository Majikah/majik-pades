# MajikPAdES Stage 2 — PDF and CMS Foundation Implementation Plan

**Status:** Source implementation submitted in PR #6; runtime, parser-hardening and interoperability acceptance gates remain open.  
**Design authority:** [Approved architecture](../specs/2026-12-28-majik-pades-design.md), [profiles/utilities addendum](../specs/2026-12-28-majik-pades-profiles-and-utils-design.md), and [PDF engine boundary](../../architecture/pdf-engine-boundary.md).  
**Repository baseline:** Phase 1 source merged in PR #5.

## 1. Goal

Deliver the reusable PDF/CMS/ASN.1 foundation required by later PAdES signing and verification work, while keeping cryptographic signing, certificate trust and PAdES level claims outside this milestone.

Use a replaceable PDF engine adapter. LibPDF provides parsing, PDF object operations, AcroForm handling and incremental serialization; MajikPAdES owns PDF signature semantics, ByteRange, CMS, ASN.1 policy, provider integration and conformance policy.

## 2. Non-negotiable constraints

- Preserve every existing signed PDF revision byte-for-byte when appending a new revision.
- Treat PDF ByteRange and the complete hexadecimal /Contents token as exact byte offsets; reject gaps, overlaps, empty segments and out-of-bounds values.
- Use detached CMS SignedData and exactly one SignerInfo per PAdES PDF signature.
- Sign the universal DER SET encoding of signedAttrs; encode the field inside SignerInfo with the implicit context-specific [0] tag.
- Enforce configurable byte, depth, node, object and page limits wherever the selected implementation makes those limits available; document limits that can only be checked after parsing.
- Fail closed on encrypted PDFs, malformed signature structures, unsupported permission transforms and modifications prohibited by DocMDP/FieldMDP.
- Use only public Majik SDK contracts for signing and key operations. Do not access private key bytes or invent a PDF-specific crypto path.
- Keep the third-party PDF engine behind PdfBackend; do not leak LibPDF or other vendor types into public core contracts.
- Do not add support packages directly merely because LibPDF uses them transitively.
- No explicit or inferred any. Keep the existing strong-type guard and strict TypeScript checks enabled.
- Do not add CI workflows unless explicitly requested.

## 3. Scope

### In scope

1. First-party bounded DER encoding and DER/BER decoding for CMS/PAdES structures.
2. Typed CMS ContentInfo, SignedData, SignerInfo, AlgorithmIdentifier and Attribute models.
3. Canonical signed-attribute encoding and mandatory contentType, messageDigest and signingCertificateV2 structures.
4. Strict PDF ByteRange utilities and fixed-size Contents placeholder embedding.
5. Isolated optional PDF backend adapter for signature-field/Signature dictionary inspection and append-only signature preparation.
6. Signature field locks, certification permission metadata and fail-closed modification preflight.
7. Focused unit tests, public package exports, dependency records, checklist and roadmap updates.
8. Explicit parser resource-risk documentation and a decision process for a future upstream contribution or maintained fork.

### Explicitly out of scope

- Generating or verifying the cryptographic signature value.
- Hashing the ByteRange with an algorithm selected from the CMS parameter registry.
- X.509 parsing/issuance, certificate/key matching, certificate-path building, revocation or trust decisions.
- PAdES B-B profile conformance or B-T/B-LT/B-LTA behavior.
- RFC 3161 TSA, DSS/VRI, archival timestamp renewal or composite hybrid signing.
- Claiming compatibility with Adobe, LibreOffice or an independent validator without version-pinned bidirectional tests.
- Owning a full PDF parser or encryption engine in this phase.

## 4. Implementation decisions

### ASN.1 and CMS

StrictAsn1Codec is a first-party implementation behind the existing Asn1Codec contract. It applies explicit maxBytes, maxDepth, maxNodes and maxValueLength limits, handles definite DER and supported BER constructed indefinite-length forms, sorts SET OF values for encoding, rejects non-canonical DER lengths/tags/INTEGERs and validates common CMS-used primitive forms.

The typed CMS model and encoder are also first-party. They enforce detached id-data, one SignerInfo, required signed attributes and canonical signed-attribute signature-input encoding. They do not delegate CMS signing or algorithm capability policy to the PDF engine.

ASN1js may be used later as an independent parser/vector oracle or for certificate structures. PKIjs may be evaluated for X.509, CRL, OCSP and TSP object models in later stages. Neither is required as a Phase 2 runtime dependency; PKIjs must not replace Majik Signature for cryptographic operations.

### PDF engine adapter

@libpdf/core@0.5.4 is integrated as a **required, exact-version direct runtime dependency** behind PdfBackend. The package is beta; the exact version pin prevents an unreviewed minor-version API change from changing the adapter. The adapter dynamically imports the already-installed dependency when first instantiated. MajikPAdES uses public LibPDF APIs for parsing, object access, form fields/widgets and incremental saves.

MajikPAdES owns the signature dictionary, ByteRange and Contents placeholder semantics. The built-in LibPDF signing/CMS path is not the authoritative PAdES signing path. The adapter uses strict parsing (lenient: false), checks input size before parsing, rejects recovered documents, checks canSaveIncrementally(), and rejects any signing path that would fall back to a full rewrite.

The adapter uses LibPDF `SignatureField.addWidget()` to keep the field widget cache synchronized, registers the widget in the page Annots array, checks the serialized output byte cap, and scans fixed placeholders in linear time. It checks object-number/page counts after parsing. These are not parser-internal allocation limits. The public parser API does not expose complete decompressed-stream, object-graph, nesting or CPU budgets. The PDF fixture/security gate remains open until the risk is mitigated and measured. The complete decision and fork criteria are recorded in [PDF Engine Boundary](../../architecture/pdf-engine-boundary.md).

### Direct dependency policy

Do not add LibPDF's implementation dependencies as direct MajikPAdES dependencies unless our own source imports them for an owned capability. PDF stream decoding and caching remain the PDF engine's responsibility. Majik Signature remains the cryptographic authority. The direct-dependency matrix is maintained in [dependency decisions](../../architecture/dependency-decisions.md).

## 5. Tasks and acceptance

### Task A — ASN.1 codec

- [x] Implement bounded DER encoder and DER/BER decoder.
- [x] Enforce canonical tag/length, INTEGER, BOOLEAN, BIT STRING, NULL and OID forms used by CMS.
- [x] Enforce byte, depth, node and primitive/constructed value limits.
- [x] Add malformed, truncated, trailing-byte, non-minimal and limit regression tests.
- [ ] Execute npm run check and codec tests.
- [ ] Cross-check exact DER bytes against an independent ASN.1 implementation and standards vectors.
- [ ] Review semantic handling of universal types beyond the CMS/PAdES types currently used.

### Task B — ByteRange and Contents

- [x] Implement canonical two-segment ByteRange creation and validation.
- [x] Require the excluded region to match the complete <...> Contents token.
- [x] Extract the exact signed bytes and embed CMS DER into a fixed-size zero-padded hexadecimal placeholder.
- [x] Reject empty segments, overlap, unmapped bytes, invalid offsets and placeholder overflow.
- [x] Add pure unit tests for boundaries, immutability and extraction.
- [ ] Execute tests in a clean install and add integration fixtures with LibPDF.

### Task C — CMS

- [x] Implement typed ContentInfo/SignedData/SignerInfo models and DER encode/decode.
- [x] Implement deterministic SET OF ordering, including implicit signedAttrs and optional certificate/revocation fields.
- [x] Build signed-attribute signature input as universal DER SET.
- [x] Build contentType, messageDigest and signingCertificateV2 structures.
- [x] Validate detached id-data structure, one SignerInfo, signer/digest version rules, matching digest OID and required signed attribute shape.
- [x] Add CMS round-trip, signer-count and signed-attribute unit tests.
- [ ] Validate algorithm-specific AlgorithmIdentifier parameters against the standards mapping registry.
- [ ] Validate CMS output against independent vectors / another CMS implementation.
- [ ] Execute the test suite and typecheck.

### Task D — PDF adapter

- [x] Add the isolated LibPDF adapter and keep the public PdfBackend contract independent of third-party types.
- [x] Parse in strict mode and reject permissive recovery.
- [x] Check LibPDF's incremental-save preflight and reject full-rewrite fallback.
- [x] Create signature dictionary, signature field/widget and fixed-size ByteRange/Contents placeholders.
- [x] Use the incremental save path, enforce the output byte cap, and compare the entire original byte prefix.
- [x] Use LibPDF field widget APIs to keep its widget cache consistent and add page annotation references.
- [x] Read signature fields, ByteRange, Contents, subFilter, FieldMDP locks and DocMDP permissions.
- [x] Reject encrypted signing, locked field additions and new field creation on certified documents.
- [x] Add prepared-signing-input helper tests.
- [x] Locate large Contents placeholders with linear-time scanning rather than quadratic byte matching.
- [ ] Verify the actual LibPDF 0.5.4 runtime API in a clean Node.js 22.12.0+ install.
- [ ] Exercise real PDF fixtures: unsigned, existing signatures, multiple revisions, malformed xref/trailer, forms/widgets, encryption, DocMDP and FieldMDP; validate the xref /Prev chain rather than relying on startxref/%%EOF marker counts.
- [ ] Prove old revision hashes and byte ranges remain unchanged after each append.
- [ ] Demonstrate parser-internal resource limits or document and mitigate residual decompression/allocation risk.

### Task E — Public package and docs

- [x] Export ./asn1, ./pdf, ./cms, root adapter APIs and ./adapters/libpdf-core.
- [x] Declare @libpdf/core@0.5.4 as a required direct runtime dependency and synchronize its resolved package graph in package-lock metadata.
- [x] Add package smoke assertions for the new package subpaths.
- [x] Add the PDF engine boundary/dependency ownership design record.
- [x] Update the checklist, roadmap, master plan, README and dependency decision record.
- [x] Add this Stage 2 plan and a Phase 2 implementation status report.
- [ ] Run package smoke and inspect generated JavaScript/declaration files.

## 6. Verification commands

Run from a clean checkout using Node.js 22.12.0 or later:

    npm ci
    npm run type-safety
    npm run typecheck
    npm test
    npm run build
    npm run package:smoke
    npm run check

Do not mark the stage complete until outputs are captured, all failures are resolved, real PDF integration fixtures pass, parser resource risks are accepted, and independent vectors have been checked.

## 7. Definition of done

Stage 2 is complete only when:

1. Clean installation, strict type-safety/typecheck, tests, build and package smoke pass.
2. Pinned LibPDF adapter passes versioned fixtures for signature creation, multiple revisions, exact ByteRange/Contents offsets, prior-revision hashes and permission transforms.
3. Parser resource risks are mitigated or explicitly accepted on measured evidence, including decompression and allocation behavior.
4. CMS/ASN.1 outputs match independent vectors and CMS algorithm-parameter policy is enforced.
5. The Stage 2 checklist and status report include reproducible evidence.

Until those requirements pass, PR #6 is an implementation submission, not a Stage 2 completion or conformance claim.
