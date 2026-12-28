# Phase 6 Implementation Status — PAdES Baseline B-LTA

**Source status:** Phase 6 B-LTA implementation was merged in [PR #10](https://github.com/Majikah/majik-pades/pull/10). The source work adds PDF document timestamps, RFC 3161 ByteRange imprint validation, archival verification, and renewal that preserves prior timestamp-authority evidence in DSS.

**Release status:** Phase 6 is not externally release-closed. Clean package execution, real PDF 1.7/PDF 2.0 fixtures, live TSA/PKI and revocation tests, and independent-validator evidence are still required. No build, test, or interoperability pass is claimed by this status record.

**Standards target:** [ETSI EN 319 142-1 V1.3.1 (2026-11)](https://www.etsi.org/deliver/etsi_en/319100_319199/31914201/01.03.01_60/en_31914201v010301p.pdf), RFC 3161, RFC 5652, ISO 32000-1 (PDF 1.7), and ISO 32000-2 (PDF 2.0).

## Source implementation

### PDF document timestamp

- Adds a separate `PdfDocumentTimeStampSnapshot` collection. A `/DocTimeStamp` is not treated as an ordinary signer signature.
- Adds optional PDF backend operations to prepare and embed a document timestamp in a new incremental revision.
- Writes an invisible signature field and a signature dictionary with `/Type /DocTimeStamp`, `/Filter /Adobe.PPKLite`, and `/SubFilter /ETSI.RFC3161`.
- Stores a bare DER RFC 3161 TimeStampToken in `/Contents`; it is not wrapped as a CMS signature-time-stamp unsigned attribute.
- Sets ByteRange to cover the entire revision containing the timestamp dictionary, excluding only the full hexadecimal Contents string.
- Preserves the original PDF prefix and re-reads/revalidates the timestamp after embedding.
- Checks that inspected signature ByteRanges terminate at a recognized PDF revision boundary.

### RFC 3161 validation

- Keeps B-T behavior unchanged by default: the messageImprint is checked against the raw CMS `SignerInfo.signature` octets.
- Adds an explicit message-imprint target for PDF document timestamps. The document-timestamp service supplies the concatenated bytes from the timestamp's PDF ByteRange.
- Forwards supplied OCSP/CRL evidence to the explicit TSA TrustProvider and retains its revocation conclusion and returned certificate path in the validation result.
- Requires a valid TrustProvider response to return a certificate path containing the TSA leaf certificate.
- Uses the existing digest registry; SHA-256 is the default and only registered SHA-2 digests are available for new timestamps.

### B-LTA archival orchestration

`PAdESArchivalValidationService` composes the existing B-LT validation service and the new document-timestamp service.

- `archive()` upgrades B-T input to B-LT, then appends the first document timestamp.
- `sealExistingBaselineBLT()` adds the first document timestamp to a document already verified as B-LT.
- `verify()` evaluates original B-LT signatures and the ordered document-timestamp sequence through the shared B-LTA evaluator.
- `renew()` first verifies the existing B-LTA chain, obtains validation material for each prior document-timestamp authority, requires a valid path and explicit good revocation result at its RFC 3161 generation time, appends the validated non-anchor path certificates and OCSP/CRL evidence to DSS, and only then adds the next document timestamp.
- Existing DSS values are retained and repeated DER objects are de-duplicated. Trust anchors are not required to be duplicated in DSS.
- Prior document timestamps are not considered archivally complete solely because an online TrustProvider lookup succeeds. Their required non-anchor path material and revocation evidence must be present in their applicable DSS view.

### Shared B-LTA profile evaluation

The new `evaluatePAdESBaselineBLTA()` evaluator requires:

- Every original signature to have valid B-LT status and the `ETSI.CAdES.detached` SubFilter.
- At least one valid PDF document timestamp.
- Strictly increasing timestamp revision numbers within the recognized PDF revision count.
- Non-decreasing RFC 3161 generation times.
- A good revocation conclusion and persisted validation material for each prior timestamp; an unknown prior revocation result remains indeterminate, and a revoked timestamp is invalid.
- The latest timestamp may await its own revocation evidence until a later renewal, when that timestamp becomes a prior timestamp.

### PDF-version-specific handling

- PDF 1.7 document-timestamp/DSS updates declare the ESIC extension at ExtensionLevel 1.
- When PDF 1.7 PAdES signatures use `ETSI.CAdES.detached`, ExtensionLevel 2 is declared as required by the target edition; an existing higher extension level is preserved.
- PDF 2.0 documents do not receive PAdES extension declarations.
- Version conformance for mixed-version incremental documents must still be verified against the PDF version applicable to each timestamp's creation revision.

## Public API and files

- `src/core/pdf/types.ts` and `src/core/pdf/pdf-backend.ts` — document-timestamp snapshots and backend operations.
- `src/adapters/libpdf-core/pdf-backend.ts` — incremental `/DocTimeStamp` writer, token embedding, inspection, DSS access, and PDF-version-aware extension handling.
- `src/core/timestamp/validator.ts` — ByteRange message-imprint target, revocation-evidence forwarding, and returned TSA chain.
- `src/core/pades/document-timestamp-service.ts` — timestamp creation and verification.
- `src/core/pades/baseline-b-lta.ts` — shared B-LTA conformance evaluator.
- `src/core/pades/archival-validation-service.ts` — B-LTA archive, verification, and renewal orchestration.
- `src/index.ts` — root exports for the new public services, types, and evaluator.
- [Stage 6 implementation plan](../superpowers/plans/2026-12-28-majik-pades-stage-6-implementation.md)
- [Interoperability matrix](interoperability-matrix.md)

## Acceptance gates still open

- [ ] Run `npm ci`, `npm run type-safety`, `npm run typecheck`, `npm test`, `npm run build`, `npm run package:smoke`, and `npm run check` in a clean Node.js 22.12.0+ environment.
- [ ] Exercise the actual LibPDF writer with real PDF 1.7 and PDF 2.0 documents, including B-T → B-LT → B-LTA, multiple signers, multiple timestamps, and repeated renewal.
- [ ] Verify each timestamp's complete revision ByteRange, exact revision boundary, VRI/DSS association, and byte-for-byte preservation of all earlier signed revisions.
- [ ] Test DocMDP, FieldMDP, encrypted PDFs, malformed revisions, oversized tokens, unsupported PDF versions, and mixed-version incremental documents.
- [ ] Exercise live TSA transport and production-like certificate-path, OCSP, and CRL services with valid, revoked, expired, stale, unknown, malformed, and unavailable evidence.
- [ ] Validate Majik-generated and third-party B-LTA files with version-pinned Adobe Acrobat/Reader, LibreOffice, and an ETSI-focused independent validator; record versions, PDF version, algorithms, direction, and evidence.
- [ ] Complete inherited parser allocation/resource-isolation and full xref/`/Prev` chain validation gates from earlier stages.

No CI workflow is added in this phase. Source implementation and authored unit tests do not establish ETSI conformance or platform compatibility by themselves.
