# Phase 5 Implementation Status — PAdES Baseline B-LT

**Status:** PAdES B-LT augmentation and verification source, PDF DSS support, and synthetic regression tests are implemented in [PR #9](https://github.com/Majikah/majik-pades/pull/9). Phase 5 is **not closed**: clean package execution, live/production PKI evidence, real PDF fixtures, and independent validation remain outstanding.

**Standards target:** ETSI EN 319 142-1 V1.3.1 (2026-11), ISO 32000-1 (PDF 1.7), ISO 32000-2 (PDF 2.0), RFC 5280, RFC 6960, RFC 5652, and RFC 3161.

**Prerequisites:** Phase 3 B-B source merged in PR #7 and Phase 4 B-T source merged in PR #8. Their clean runtime, real credential/PDF, live TSA, parser-resource, independent-vector, and interoperability gates remain inherited release prerequisites.

## Delivered in source

### B-LT eligibility and certificate targets

`PAdESLongTermValidationService` is composed over the existing PDF backend, certificate provider, and B-B/B-T baseline service. It does not replace the existing signer or timestamp implementation.

- B-LT augmentation requires an existing B-T signature whose document integrity, CMS signature, timestamp, and B-T profile conformance are established by the baseline verifier.
- The current MajikPAdES CMS profile requires one SignerInfo and SigningCertificateV2 binding. The signer certificate is resolved from the signed CMS object.
- Each signature-time-stamp token is parsed and its TSA certificate is resolved through SigningCertificateV2. The token's generation time is used as the validation time for that TSA path and as the signer's trusted time.
- The signer and TSA leaf certificates remain in the signed CMS/TimeStampToken containers. Only additional certificates in the validated certification paths are added to DSS, avoiding duplicate certificate values.

### Validation-material acquisition and trust boundary

`PAdESValidationMaterialProvider` is an explicit injection point for candidate intermediate certificates, OCSP responses, and CRLs. Its request includes the signature snapshot, target certificate, target role, and validation time; it does not receive the full PDF document.

The provider only obtains candidate material. It does not make trust decisions. Network-enabled implementations are responsible for:
- URI allow-lists and restrictions on certificate-provided AIA/CRLDP locations;
- redirect policy, DNS/IP rebinding controls, and SSRF protection;
- bounded timeouts, response sizes, and retry policy;
- safe handling of private or internal PKI infrastructure.

The injected `TrustProvider` remains the authoritative policy boundary. For each signer/TSA path it receives explicit trust anchors, candidate intermediates, the trusted validation time, and the relevant OCSP/CRL bytes. It is responsible for certificate path validation, OCSP responder authorization, evidence signatures, issuer/serial/scope matching, freshness, and the aggregate revocation conclusion.

`TrustValidationResult.revocationStatus` is optional so existing B-B/B-T provider implementations remain source-compatible. B-LT requires an explicit `"good"` result for both the signer and each TSA path. `"revoked"` is invalid; `"unknown"`, `"indeterminate"`, `"not-evaluated"`, missing status, or provider failure cannot be promoted to good.

### DER and resource checks

Before trust evaluation and persistence, every supplied certificate, OCSP response, and CRL:
- must be a non-empty `Uint8Array`;
- must fit the per-value limit (16 MiB);
- must decode as one bounded DER value;
- must have an outer ASN.1 SEQUENCE;
- contributes to a 64 MiB aggregate validation-material limit.

The PDF adapter repeats validation before persistence. Semantic validation of the X.509, OCSPResponse, and CertificateList contents remains the responsibility of the certificate/trust providers.

### PDF Document Security Store

The LibPDF backend provides append/read operations for DSS validation data.

- `/Certs`, `/OCSPs`, and `/CRLs` contain indirect references to streams holding DER values.
- Identical values are deduplicated by SHA-256. Existing DSS values are preserved.
- Updates use LibPDF's incremental writer, reject encrypted or non-appendable documents, enforce configured bounds, and check that the complete previous PDF byte prefix is unchanged.
- When the keys are present, arrays must contain stream references and must not be empty. Decoded stream values are bounded after decoding.
- A malformed DSS type, non-stream entry, unresolved reference, or invalid VRI-to-DSS relationship fails closed.

### PDF-version-specific rules

**PDF 1.7 / ISO 32000-1**
- DSS is added as an ETSI extension.
- The catalog receives the ETSI `/Extensions /ESIC` declaration with `/BaseVersion /1.7` and `/ExtensionLevel 1`, preserving a higher existing level.
- VRI is not emitted, in line with ETSI's recommendation for ISO 32000-1 extensions.

**PDF 2.0 / ISO 32000-2**
- DSS is written as a native PDF 2.0 structure. No `/ESIC` or `/ADBE` PAdES extension declaration is added.
- Optional VRI can be written to bind validation references to an individual signature.
- VRI `/Cert`, `/OCSP`, and `/CRL` entries reference only values that also exist in the global DSS arrays.
- The VRI key is derived from the complete serialized hexadecimal `/Contents` string bytes. The key hash is an index convention; it is not a signature digest or a claim that SHA-1 is suitable for new signatures.
- When a VRI entry exists, an absent per-signature array remains absent; it is not treated as a reference to unrelated document-wide values.

The adapter currently accepts PDF 1.7 and PDF 2.0 for B-LT augmentation. Other PDF versions fail closed rather than receiving an unqualified extension declaration.

### B-LT verification

Verification reads the DSS data associated with each signature, invokes the base B-T verifier, and then validates the signer and TSA paths using the embedded path certificates, caller-supplied trust anchors, and embedded revocation evidence. It does not silently use caller-supplied external intermediates to repair an incomplete DSS.

The B-LT evaluator keeps these dimensions distinct:
- PDF integrity;
- document cryptographic signature;
- certificate path;
- revocation;
- trusted timestamp;
- B-LT profile conformance;
- overall status.

A valid B-LT result requires a valid B-T base, complete signer/TSA certificate paths, explicit good revocation results, and embedded DSS evidence. Missing or incomplete material is non-conformant or indeterminate as appropriate. Trust-provider exceptions produce indeterminate diagnostics, never a valid result.

## Regression coverage authored

- B-LT profile evaluator: all-good conformance, revoked/missing evidence rejection, unknown/indeterminate status, and rejection of direct B-B-to-B-LT promotion.
- Service guardrails: fail-closed behavior when the PDF backend lacks DSS append/read capabilities.
- Synthetic B-T-to-B-LT lifecycle: creates a test B-T signature and token, obtains synthetic DER revocation data, validates it through explicit test providers, appends mock DSS data, and verifies the resulting B-LT report.

These are source tests only until executed. The synthetic trust provider does not validate real OCSP or CRL signatures, responder authorization, freshness, issuer scope, or certificate revocation status. The memory PDF backend does not establish LibPDF serialization or external PDF interoperability.

## Verification record

The following commands have **not** been executed for this Phase 5 branch; no passing test or build result is claimed:

```powershell
npm ci
npm run type-safety
npm run typecheck
npm test
npm run build
npm run package:smoke
npm run check
```

| Evidence | Status |
|---|---|
| B-LT profile evaluator source and unit tests | Authored; execution pending |
| Synthetic B-T-to-B-LT service lifecycle test | Authored; execution pending |
| Clean install, type-safety, typecheck, tests, build, package smoke | Not run |
| Real OCSPResponse and CRL validation | Not tested |
| Real responder authorization/freshness/scope/revocation cases | Not tested |
| Production validation-material acquisition provider | Not tested |
| Real signer/TSA certificates and production trust anchors | Not tested |
| Real Majik Key + Majik Signature credential flow | Not tested |
| Real LibPDF-backed PDF 1.7 DSS augmentation | Not tested |
| Real LibPDF-backed PDF 2.0 DSS/VRI augmentation | Not tested |
| Multi-signature and multi-revision B-LT fixtures | Not tested |
| PDF 1.7 ESIC/PDF 2.0 VRI validation by independent tools | Not tested |
| Adobe Acrobat/Reader B-LT interoperability | Not tested |
| LibreOffice B-LT interoperability | Not tested |
| DSS B-LT interoperability | Not tested |
| Independent validator for ETSI EN 319 142-1 V1.3.1 | Not tested |

No CI workflow was added.

## Remaining Phase 5 acceptance gates

1. Run `npm ci`, `npm run check`, and `npm run package:smoke` on Node.js 22.12.0+ from a clean checkout. Record actual command output and fix all issues.
2. Test real RFC 6960 OCSPResponse and RFC 5280 CRL values. Include good, revoked, unknown, stale, not-yet-valid, wrong issuer, wrong serial, wrong scope, unauthorized responder, invalid signature, and provider-unavailable cases.
3. Implement or configure a production-hardened validation-material provider. Test URI allow-lists, redirects, size caps, timeouts, DNS rebinding, SSRF defenses, and private PKI policy.
4. Exercise real Majik Key credentials, matching signer certificates, timestamp-authority certificates, certificate chains, and production trust anchors.
5. Run real LibPDF-backed B-LT augmentation/verification for PDF 1.7 and PDF 2.0. Verify incremental xref/trailer behavior, DSS/VRI structures, and byte-for-byte preservation of previous signed revisions.
6. Test multiple signatures, multiple TSA tokens, existing DSS/VRI, repeated augmentation, and certification/field-lock scenarios against real PDFs.
7. Validate generated and third-party B-LT documents in both directions against exact-version Adobe Acrobat/Reader, LibreOffice, DSS, and an independent validator covering ETSI EN 319 142-1 V1.3.1. Record exact builds, OS, PDF revision version, algorithm, trust policy, direction, and artifacts.
8. Close inherited Phase 2 parser-resource and independent ASN.1/CMS vector gates, plus Phase 3/4 real credential, real-PDF, and live-TSA requirements.

Until those gates are evidenced, Phase 5 is an implementation submission rather than a completed standards-conformance or interoperability milestone.
