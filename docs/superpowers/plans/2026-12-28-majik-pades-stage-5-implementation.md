# Stage 5 Implementation Plan — PAdES Baseline B-LT

**Repository:** `Majikah/majik-pades`  
**Branch:** `feat/phase-5-pades-b-lt`  
**Target:** ETSI EN 319 142-1 V1.3.1 (2026-11), B-LT  
**Prerequisites:** B-B and B-T source merged; all inherited runtime/security/interoperability gates remain applicable.

## Objective

Augment a valid B-T PDF signature with the complete validation material required to validate its signer and incorporated TSA certificates at trusted time. Persist that material in the PDF Document Security Store (DSS) using incremental updates and verify the resulting B-LT state without treating embedded material as trusted merely because it is present.

## Architecture

### 1. Reuse the existing PAdES and PKI boundaries

- Compose the existing B-B/B-T `PAdESBaselineService`; do not duplicate CMS, ByteRange, timestamp, or signature verification.
- Resolve signer and TSA leaf certificates through the CMS `SigningCertificateV2` bindings.
- Use the RFC 3161 token generation time as the trusted validation time.
- Keep certificate metadata in `CertificateProvider`, trust/path and revocation conclusions in `TrustProvider`, and candidate data retrieval in `PAdESValidationMaterialProvider`.
- Require caller-supplied signature verifiers and explicit trust anchors for signer and TSA paths.

### 2. Acquire and validate validation material

For each signer and each incorporated TSA certificate:
1. Inspect the leaf certificate and reject CA targets or certificates not valid at the relevant trusted time.
2. Ask the explicit validation-material provider for candidate path certificates, DER OCSP responses, and DER CRLs. The provider receives only the signature snapshot, target certificate, role, and validation time.
3. Bound item and aggregate sizes and reject malformed DER values before passing them to trust evaluation.
4. Call the appropriate TrustProvider with explicit anchors, candidate intermediates, validation time, and revocation evidence.
5. Require a valid path, a returned full path containing the target certificate, and explicit `revocationStatus: "good"`. An incomplete or unavailable trust decision cannot be used for B-LT.
6. Retain only path certificates not already carried in CMS/TimeStampToken, as well as the revocation evidence used for the successful validation.

Network fetchers are not part of the core. A network-enabled material provider must enforce AIA/CRLDP URI allow-lists, SSRF defenses, DNS/IP rebinding controls, redirect policy, response limits, timeouts, and its operator's private-PKI policy.

### 3. Persist the DSS incrementally

- Append indirect streams for DER certificates, OCSPResponse objects, and CertificateList values to global DSS arrays.
- Deduplicate identical values by SHA-256 and preserve existing DSS content.
- Use the pinned LibPDF incremental writer. Reject encrypted or non-appendable documents and assert previous document bytes are unchanged.
- For PDF 1.7, add the ETSI `ESIC` extension declaration at ExtensionLevel 1 and omit VRI.
- For PDF 2.0, use native DSS structures and optionally add signature-specific VRI references. Every VRI reference must also exist in the global DSS arrays.
- Derive PDF 2.0 VRI keys from the complete hexadecimal Contents representation as required by the target ETSI edition.

### 4. Verify B-LT after persistence

- Re-read DSS/VRI through the PDF backend.
- Validate stream references, DER bounds, optional VRI membership, and the association with the signature.
- Re-run the base B-T verification.
- Rebuild the signer and TSA paths using DSS certificates and explicit trust anchors; evaluate embedded OCSP/CRL evidence at the trusted times.
- Require good status for signer and all TSA paths.
- Report PDF integrity, CMS signature, certificate path, revocation, timestamp, profile conformance, and overall validity separately.

## Public API and provider contracts

The implementation introduces:
- `PAdESValidationMaterialProvider`, `PAdESValidationMaterialRequest`, and `PAdESValidationMaterial`;
- optional `TrustValidationResult.revocationStatus` for backward compatibility with B-B/B-T providers; B-LT requires explicit `good`;
- `PdfDssValidationData` and optional DSS read/write methods on `PdfBackend`;
- `evaluatePAdESBaselineBLT()`;
- `PAdESLongTermValidationService.augment()` and `.verify()`.

The PDF backend methods remain optional in the interface so existing implementations continue to type-check. B-LT explicitly fails closed when the active backend does not implement them.

## Test strategy

- Unit-test evaluator outcomes for complete, revoked, missing, unknown, and non-B-T inputs.
- Test service guardrails for missing DSS capabilities.
- Test a synthetic B-T-to-B-LT lifecycle using mock PDF, certificate, TSA, trust, and material-provider implementations.
- Add real PDF integration tests for PDF 1.7 and PDF 2.0, multiple signatures, pre-existing DSS/VRI, and revision preservation.
- Test semantic OCSP/CRL cases through a real trust-provider implementation or independent fixture suite.

## Completion criteria

Source implementation is not sufficient to close Stage 5. Closure requires:
- clean Node.js 22.12.0+ install and `npm run check` plus `npm run package:smoke`;
- real OCSP/CRL verification, including responder authorization and freshness/scope failure cases;
- real Majik signer/TSA credentials and explicit production trust anchors;
- real LibPDF-backed PDF 1.7/PDF 2.0 B-LT fixtures proving append-only preservation;
- exact-version bidirectional Adobe Acrobat/Reader, LibreOffice, DSS, and independent ETSI EN 319 142-1 V1.3.1 validator evidence;
- closure of inherited Stage 2 parser-resource and independent-vector gates and Stage 3/4 credential/PDF/TSA evidence.

## Current execution record

Implementation and synthetic test source are submitted in PR #9. Package commands, real PKI, real PDF, and independent-validator tests have not been executed in the authoring environment. No passing build/test result or external conformance claim is made. No CI workflow is added.
