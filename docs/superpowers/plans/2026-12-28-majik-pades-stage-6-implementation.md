# Stage 6 Implementation Plan — PAdES Baseline B-LTA

**Repository:** `Majikah/majik-pades`  
**Branch:** `feat/phase-6-pades-b-lta`  
**Target:** [ETSI EN 319 142-1 V1.3.1 (2026-11)](https://www.etsi.org/deliver/etsi_en/319100_319199/31914201/01.03.01_60/en_31914201v010301p.pdf), PAdES Baseline B-LTA  
**Prerequisites:** B-B, B-T, and B-LT source workflows are already merged. Their separate runtime, real-PKI/PDF, and independent-validator gates remain inherited prerequisites.

## Objective

Implement the B-LTA source workflow: append and validate PDF document timestamps, establish the timestamp's ByteRange coverage, preserve the evidence needed for archival validation, and renew the archival timestamp chain without rewriting previously signed revisions.

Keep a PDF document timestamp distinct from a B-T signature-time-stamp attribute. The former timestamps a PDF revision; the latter timestamps a CMS SignerInfo signature value.

## Standards invariants

1. A PDF document timestamp uses a signature dictionary with `/Type /DocTimeStamp`, `/SubFilter /ETSI.RFC3161`, and a bare RFC 3161 TimeStampToken in `/Contents`. Its field is invisible and it must not carry signer-only metadata.
2. The ByteRange covers the complete PDF revision containing the document timestamp dictionary, excluding only the full hexadecimal Contents string. The RFC 3161 messageImprint hashes the concatenated ByteRange bytes, not `SignerInfo.signature`.
3. Every timestamp is bound to its own revision boundary. Later DSS and timestamp updates are new incremental revisions and must preserve all earlier signed bytes.
4. Before adding a renewal timestamp, preserve the validation materials for the original signer, signature timestamp authorities, and all earlier document-timestamp authorities. A later document timestamp then seals the revision containing the updated DSS.
5. Certificates and revocation objects in a PDF are evidence, not trust anchors. Every path and revocation decision uses explicit trust providers, anchors, validation time, and policy. Unknown revocation is never promoted to good.
6. For earlier document timestamps, required non-anchor TSA path certificates and the OCSP/CRL evidence used for the revocation conclusion must be present in the applicable DSS view. An out-of-band successful lookup is not a substitute for persisted archival evidence.
7. PDF 1.7 and PDF 2.0 have different extension rules. PDF 1.7 requires ESIC ExtensionLevel 1 for the document-timestamp/DSS extensions and ExtensionLevel 2 when using `ETSI.CAdES.detached`; PDF 2.0 must not receive PAdES extension declarations.
8. Evaluate version-specific conformance against the PDF version applicable to the revision where the timestamp/signature was created. Mixed-version incremental documents require dedicated runtime fixtures.
9. Use the registered SHA-2 digest set for new timestamps, with SHA-256 as the default. Do not use MD5 or SHA-1 for new timestamps.

## Implementation architecture

### Document timestamp primitives

- Extend the PDF backend boundary with prepared-document-timestamp and embed-document-timestamp operations.
- Add a distinct `PdfDocumentTimeStampSnapshot` collection to the parsed PDF snapshot.
- Create an invisible `/DocTimeStamp` signature field using the incremental PDF writer.
- Validate the RFC 3161 ContentInfo at the PDF boundary and keep the token bare in `/Contents`.
- Preserve the original byte prefix and validate the completed signature ByteRange.

### Correct message-imprint target

- Keep the default B-T validation path unchanged: hash the raw CMS SignerInfo.signature octets.
- Add an explicit message-imprint target for PDF document timestamps.
- Pass the exact extracted PDF ByteRange bytes to the RFC 3161 validator.
- Forward the applicable revocation evidence to the injected TSA TrustProvider and retain the resulting path and revocation status.

### Archival workflow

- Compose `PAdESLongTermValidationService` and `PAdESDocumentTimeStampService`; do not duplicate signer or signature-timestamp validation logic.
- Support archive from B-T and sealing a document that is already verified as B-LT.
- Verify the original B-LT signatures and the ordered document timestamp sequence with one shared B-LTA evaluator.
- Before a renewal timestamp, obtain and validate each earlier document-timestamp authority's path and revocation evidence at the token generation time.
- Append the validated non-anchor path certificates and OCSP/CRL objects to the appropriate DSS/VRI, retain existing data, de-duplicate identical DER objects, then create the next document timestamp.
- Do not require trust anchors to be duplicated in the PDF.

### Safety and provider boundaries

- Network acquisition stays behind injected providers. Network-enabled implementations must enforce URI allow-lists, SSRF defenses, DNS/IP rebinding policy, redirect rules, response limits, and timeouts.
- Trust providers remain responsible for path building, responder authorization, revocation evidence signatures, scope, freshness, and revocation conclusions.
- Keep bounded DER, CMS, PDF, timestamp, and DSS inputs.
- Fail closed when the backend cannot write incremental document timestamps or read/write DSS data.
- Keep CI out of scope; do not add workflow files as part of this phase.

## Authored validation

- Unit coverage is added for using the PDF ByteRange as the RFC 3161 message-imprint target and forwarding revocation evidence.
- Unit coverage is added for the separate document-timestamp service's empty verification and fail-closed backend behavior.
- Profile-evaluator tests cover valid B-LTA chains, unknown/revoked evidence, missing persisted DSS material, B-LT prerequisites, SubFilter requirements, and monotonic revision/time order.

## Acceptance plan — not yet executed

1. Run clean-install, type-safety, typecheck, full Vitest, build, package smoke, and aggregate checks on Node.js 22.12.0+.
2. Exercise actual PDF 1.7 and PDF 2.0 B-T → B-LT → B-LTA documents, multiple signatures/timestamps, and repeated renewal with the pinned LibPDF runtime.
3. Verify exact revision coverage, VRI/DSS associations, and byte-for-byte preservation of all previous signed revisions.
4. Exercise DocMDP/FieldMDP, encrypted, malformed, oversized, and mixed-version incremental documents.
5. Test live TSA, certificate-path, OCSP, and CRL handling for valid, revoked, expired, stale, unknown, malformed, and unavailable evidence.
6. Validate generated and third-party B-LTA PDFs using pinned Adobe Acrobat/Reader, LibreOffice, and an ETSI-focused independent validator. Record exact builds and test directions in the interoperability matrix.

## Completion policy

The pull request completes the source implementation and keeps the execution/conformance gates visible. It does not claim ETSI certification, universal B-LTA interoperability, or successful runtime validation until the acceptance evidence above is captured.
