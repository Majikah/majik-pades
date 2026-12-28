# MajikPAdES Stage 2 — PDF and CMS Foundation Implementation Plan

**Status:** Source implementation submitted in PR #6; runtime and interoperability acceptance gates remain open.  
**Design authority:** [Approved architecture](../specs/2026-12-28-majik-pades-design.md) and [profiles/utilities addendum](../specs/2026-12-28-majik-pades-profiles-and-utils-design.md).  
**Repository baseline:** Phase 1 source merged in PR #5.

## 1. Goal

Deliver the reusable PDF/CMS/ASN.1 foundation required by later PAdES signing and verification work, while keeping cryptographic signing, certificate trust and PAdES level claims outside this milestone.

## 2. Non-negotiable constraints

- Preserve every existing signed PDF revision byte-for-byte when appending a new revision.
- Treat PDF ByteRange and the complete hexadecimal /Contents token as exact byte offsets; reject gaps, overlaps, empty segments and out-of-bounds values.
- Use detached CMS SignedData and exactly one SignerInfo per PAdES PDF signature.
- Sign the universal DER SET encoding of signedAttrs; encode the field inside SignerInfo with the implicit context-specific [0] tag.
- Enforce configurable byte, depth, node, object and page limits wherever the selected implementation makes those limits available; document limits that can only be checked after parsing.
- Fail closed on encrypted PDFs, malformed signature structures, unsupported permission transforms and modifications prohibited by DocMDP/FieldMDP.
- Use only public Majik SDK contracts for future signing and key operations. This stage must not access private key bytes or invent a PDF-specific crypto path.
- No explicit or inferred any. Keep the existing strong-type guard and strict TypeScript checks enabled.
- Do not add CI workflows unless explicitly requested.

## 3. Scope

### In scope

1. First-party bounded DER encoding and DER/BER decoding for CMS/PAdES structures.
2. Typed CMS ContentInfo, SignedData, SignerInfo, AlgorithmIdentifier and Attribute models.
3. Canonical signed-attribute encoding and the mandatory contentType, messageDigest and signingCertificateV2 attribute structures.
4. Strict PDF ByteRange utilities and fixed-size Contents placeholder embedding.
5. A PDF backend adapter for signature-field/Signature dictionary inspection and append-only signature preparation.
6. Signature field locks, certification permission metadata and fail-closed modification preflight.
7. Focused unit tests, public package exports, dependency records, checklist and roadmap updates.

### Explicitly out of scope

- Generating or verifying the cryptographic signature value.
- Hashing the ByteRange with an algorithm selected from the CMS parameter registry.
- X.509 parsing/issuance, certificate/key matching, certificate-path building, revocation or trust decisions.
- PAdES B-B profile conformance or any B-T/B-LT/B-LTA behavior.
- RFC 3161 TSA, DSS/VRI, archival timestamp renewal or composite hybrid signing.
- Claiming compatibility with Adobe, LibreOffice or an independent validator without version-pinned bidirectional tests.

## 4. Implementation decisions

### ASN.1

StrictAsn1Codec is a first-party implementation behind the existing Asn1Codec contract. It applies explicit maxBytes, maxDepth, maxNodes and maxValueLength limits, handles definite DER and supported BER constructed indefinite-length forms, sorts SET OF values for encoding, rejects non-canonical DER lengths/tags/INTEGERs and validates common CMS-used primitive forms.

It is deliberately not advertised as a complete semantic implementation of every ASN.1 universal type. The implementation must be checked against independent DER/BER vectors before it becomes a release-grade codec.

### PDF object model

@cantoo/pdf-lib is integrated as an **optional peer** at ^2.11.1 so consumers of the pure CMS/ASN.1 modules do not have to install the PDF backend. MajikPAdES owns the PDF signature dictionary, ByteRange and Contents placeholder semantics. Cantoo supplies the low-level parser/object model and incremental serialization mechanism.

The adapter checks the input byte limit before parsing and checks indirect-object/page counts after parsing. The latter are not parser-internal allocation limits. The PDF fixture/security gate remains open until it is demonstrated that the parser can be safely bounded for hostile inputs.

The adapter refuses encrypted-PDF signing. It refuses to add new fields to PDFs with DocMDP certification until a compliant pre-existing empty signature-field workflow is implemented. It reads FieldMDP and DocMDP metadata and fails closed when the requested new field is locked.

## 5. Tasks and acceptance

### Task A — ASN.1 codec

- [x] Implement bounded DER encoder and DER/BER decoder.
- [x] Enforce canonical tag/length, INTEGER, BOOLEAN, BIT STRING, NULL and OID forms used by CMS.
- [x] Enforce byte, depth, node and primitive/constructed value limits.
- [x] Add malformed, truncated, trailing-byte, non-minimal and limit regression tests.
- [ ] Execute npm run check and the codec test suite.
- [ ] Cross-check exact DER bytes against an independent ASN.1 implementation and standards vectors.
- [ ] Review semantic handling of universal types beyond the CMS/PAdES types currently used.

### Task B — ByteRange and Contents

- [x] Implement canonical two-segment ByteRange creation and validation.
- [x] Require the excluded region to match the complete <...> Contents token.
- [x] Extract the exact signed bytes and embed CMS DER into a fixed-size zero-padded hexadecimal placeholder.
- [x] Reject empty segments, overlap, unmapped bytes, invalid offsets and placeholder overflow.
- [x] Add pure unit tests for boundaries, immutability and extraction.
- [ ] Execute tests in a clean install and add integration fixtures with a real PDF parser/writer.

### Task C — CMS

- [x] Implement typed ContentInfo/SignedData/SignerInfo models and DER encode/decode.
- [x] Implement deterministic SET OF ordering, including implicit signedAttrs and optional certificate/revocation fields.
- [x] Build the signed-attribute signature input as universal DER SET.
- [x] Build contentType, messageDigest and signingCertificateV2 structures.
- [x] Validate detached id-data structure, one SignerInfo, signer/digest version rules, matching digest OID and required signed attribute shape.
- [x] Add CMS round-trip, signer-count and signed-attribute unit tests.
- [ ] Validate algorithm-specific AlgorithmIdentifier parameters against the standards mapping registry.
- [ ] Validate CMS output against independent vectors / another CMS implementation.
- [ ] Execute the test suite and typecheck.

### Task D — PDF adapter

- [x] Add an optional Cantoo adapter and keep the public PdfBackend contract independent of third-party types.
- [x] Create a signature dictionary, widget field and fixed-size ByteRange/Contents placeholders.
- [x] Use the incremental update save path and verify the output preserves the original byte prefix.
- [x] Read signature fields, ByteRange, Contents, subFilter, FieldMDP lock and DocMDP permission metadata.
- [x] Reject encrypted signing, locked field additions, and new field creation on certified documents.
- [x] Add pure prepared-signing-input helper tests.
- [ ] Verify the actual Cantoo runtime API against pinned @cantoo/pdf-lib in a clean Node.js 22.12.0+ install.
- [ ] Exercise real PDF fixtures: unsigned, existing signatures, multiple revisions, malformed xref/trailer, forms/widgets, encryption, DocMDP and FieldMDP; validate the xref /Prev chain rather than relying on the current startxref/%%EOF marker count.
- [ ] Prove old revision hashes and byte ranges remain unchanged after each append.
- [ ] Demonstrate parser-internal resource limits or document and mitigate the residual parser allocation risk.

### Task E — Public package and docs

- [x] Export ./asn1, ./pdf, ./cms, root adapter APIs and ./adapters/cantoo-pdf-lib.
- [x] Declare @cantoo/pdf-lib as an optional peer dependency and synchronize package-lock metadata.
- [x] Add package smoke assertions for new package subpaths.
- [x] Update the checklist, roadmap, master plan and dependency decision record.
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

Do not mark the stage complete until the outputs are captured, all failures are resolved, the real PDF integration fixtures pass, and independent vectors have been checked.

## 7. Definition of done

Stage 2 is complete only when:

1. The clean installation, strict type-safety/typecheck, complete tests, build and package smoke pass.
2. The pinned PDF adapter passes versioned fixtures for signature creation, multiple revisions, exact ByteRange/Contents offsets, prior-revision hashes, permission transforms and hostile inputs.
3. The parser's resource-limit story is accepted and documented, including limits applied before parsing.
4. CMS/ASN.1 outputs match independent vectors, and the CMS algorithm parameter policy is enforced.
5. The Stage 2 checklist and status report include reproducible evidence.

Until those requirements pass, PR #6 is an implementation submission, not a Stage 2 completion/conformance claim.
