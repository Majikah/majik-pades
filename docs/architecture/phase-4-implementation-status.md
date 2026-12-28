# Phase 4 Implementation Status — PAdES Baseline B-T

**Status:** RFC 3161 B-T signing/verification source and regression tests were merged in [PR #8](https://github.com/Majikah/majik-pades/pull/8). Phase 4 is **not closed**: package checks have not been executed in a clean checkout, and real TSA, real credential/PDF, and independent-validator evidence remain required.

**Standards target:** ETSI EN 319 142-1 V1.3.1 (2026-11), ETSI EN 319 122-1 V1.3.1, RFC 3161, RFC 5652, and RFC 5816.

**Prerequisite status:** Phase 3 B-B source merged in PR #7. Phase 2/3 runtime, parser-resource, real PDF, real Majik credential, independent ASN.1/CMS vector, and external interoperability gates remain open and are inherited release prerequisites.

## Delivered in source

### RFC 3161 request and response processing

`src/core/timestamp/rfc3161.ts` provides:
- Bounded DER TimeStampReq creation with version 1, a validated MessageImprint, optional requested policy, nonce, and certReq TRUE.
- Cryptographically generated request nonces by default. Caller nonces are validated as positive integers; retry attempts do not reuse a caller-supplied nonce.
- TimeStampResp parsing, PKIStatusInfo validation, and extraction of the DER TimeStampToken only for granted/grantedWithMods responses.
- Bounded TSTInfo parsing for policy, MessageImprint, serial number, GeneralizedTime, Accuracy, ordering, nonce, TSA GeneralName, and extensions.
- Rejection of unsupported critical TSTInfo extensions and malformed or out-of-range values.

### Signature-time-stamp binding

The B-T service hashes the raw CMS `SignerInfo.signature` octets using the digest selected for the document signature. It does not hash the PDF, the signed attributes, or a DER-encoded OCTET STRING wrapper.

The token validator checks:
- The TimeStampToken is CMS ContentInfo wrapping SignedData with id-ct-TSTInfo content.
- The TSA SignedData contains one SignerInfo and a matching digestAlgorithms entry.
- Signed contentType and messageDigest attributes cover the TSTInfo content.
- TSTInfo MessageImprint matches the raw document SignerInfo.signature bytes.
- Response policy, nonce, digest algorithm, and imprint match the submitted request when validating a signing response.
- SigningCertificate or SigningCertificateV2 identifies the unique embedded TSA certificate and the CMS SignerIdentifier identifies that same certificate.

### TSA certificate and trust validation

`NodeX509CertificateProvider` now exposes subject Name DER, ExtendedKeyUsage purpose OIDs, and the EKU critical bit in addition to the existing X.509 metadata.

The timestamp validator requires:
- An end-entity TSA certificate (a certificate explicitly marked CA is rejected).
- digitalSignature or contentCommitment KeyUsage.
- A critical, exclusive id-kp-timeStamping ExtendedKeyUsage.
- Certificate validity at the token genTime.
- Any included directoryName TSA identity to match the certificate subject.
- A caller-supplied SignatureProvider matching the exact TSA CMS signature AlgorithmIdentifier.
- An injected TrustProvider and explicit trust anchors. The TSA path is checked at genTime; certificates embedded in the token are not trust anchors.

A malformed token or a cryptographically false signature is invalid. A missing verifier is unsupported. A missing trust configuration or provider execution failure is indeterminate rather than falsely reported as an invalid signature.

### PAdES B-T signing and verification

`PAdESBaselineService` now supports B-B and B-T:
- B-T signing requires an explicit TSA provider, TSA signature-verification providers, a TrustProvider, and explicit trust anchors.
- A bounded timeout and one-to-three transport attempts are supported. Each automatic retry creates a fresh nonce; a caller-supplied nonce is allowed only for a single attempt.
- Only transient transport failures are retried. A malformed, denied, mismatched, or untrusted response fails closed.
- A validated TimeStampToken is added as the CAdES signature-time-stamp unsigned CMS attribute (OID `1.2.840.113549.1.9.16.2.14`).
- The PDF still contains one SignerInfo. The timestamp is embedded without changing the document signature input or the incremental PDF placeholder workflow.
- Verification checks every signature-time-stamp attribute and reports timestamp status separately from PDF integrity, document signature validity, signer certificate-path status, and profile conformance.
- B-LT and B-LTA remain unsupported and fail closed.

### HTTP TSA transport

`HttpTsaProvider` provides a concrete transport adapter:
- HTTPS is required by default; clear-text HTTP needs explicit opt-in for controlled development/test environments.
- Redirects are rejected. URL credentials and fragments are rejected.
- Request/response media types are enforced.
- Response size is checked from Content-Length when available and during streamed reads.
- A fetcher can be injected for tests; token trust is never delegated to the HTTP adapter.

## Regression coverage authored

- RFC 3161 request construction, nonce behavior, invalid imprint length, granted/denied response handling, TSTInfo parsing, and Accuracy bounds.
- TimeStampToken CMS signature, raw SignerInfo.signature imprint, request nonce/policy, certificate binding, and TSA trust checks.
- TSA trust-provider outage classification.
- HTTPS transport, media-type/status rejection, explicit HTTP opt-in, and streamed response limits.
- PAdES B-T service signing/verification with a synthetic TSA token and explicit test trust provider.
- B-T service timeout behavior and the requirement for explicit timestamp configuration.

These tests are source evidence only until they are executed. Synthetic certificate and trust-provider fixtures do not establish the behavior of a live TSA or production PKI.

## Verification record

No clean repository checkout with DNS/npm access was available in the authoring environment. The following commands have **not** been executed for this branch; no passing test or build result is claimed:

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
| RFC 3161 source and unit tests authored | Implemented; execution pending |
| B-T service test authored | Implemented; execution pending |
| HTTP TSA adapter tests authored | Implemented; execution pending |
| Clean npm install and aggregate checks | Not run |
| Retry-count/fresh-nonce regression execution | Not tested |
| Live TSA request/response | Not tested |
| Real TSA certificate, chain, and trust policy | Not tested |
| Real Majik Key + Majik Signature credential flow | Not tested |
| Real LibPDF-backed B-T PDF fixtures | Not tested |
| Adobe Acrobat/Reader B-T interoperability | Not tested |
| LibreOffice B-T interoperability | Not tested |
| DSS B-T interoperability | Not tested |
| Independent validator for ETSI EN 319 142-1 V1.3.1 | Not tested |

No CI workflow was added.

Phase 4 source was merged on 2026-12-28. The merge does not change the outstanding runtime, live-TSA, real-credential/PDF, or independent-validator acceptance requirements.

## Remaining Phase 4 acceptance gates

1. Run `npm ci`, `npm run check`, and `npm run package:smoke` on Node.js 22.12.0+ from a clean checkout; resolve all issues and record actual output.
2. Execute the authored retry-count/fresh-nonce regression test for recoverable TSA transport failures; exercise timeout, unavailable server, malformed response, denied status, wrong nonce, wrong policy, wrong imprint, bad token signature, and trust-provider errors.
3. Request timestamps from a live TSA using a real certificate, certificate chain, and explicit production trust policy.
4. Exercise B-T with a real Majik Key signing key, matching X.509 signer certificate, and registered Majik Signature handler.
5. Run real LibPDF-backed B-T signing and verification fixtures. Check CMS Contents reservation/overflow, xref/trailer chain behavior, ByteRange, and byte-for-byte preservation of prior signed revisions.
6. Validate B-T PDFs in both directions against exact-version Adobe Acrobat/Reader, LibreOffice, DSS, and an independent validator that explicitly covers ETSI EN 319 142-1 V1.3.1. Record exact product/build, OS, profile, algorithms, certificate/trust policy, direction, and result.
7. Close inherited Phase 2 parser-resource, independent ASN.1/CMS vector, and Phase 3 real PDF/credential gates.

Until those gates are evidenced, Phase 4 is an implementation submission rather than a completed standards-conformance or interoperability milestone.
