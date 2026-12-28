# MajikPAdES Stage 3 — PAdES Baseline B-B Implementation Plan

**Status:** Source implementation submitted in PR #7; execution and independent conformance gates remain open.  
**Design authority:** [Approved architecture](../specs/2026-12-28-majik-pades-design.md), [profile and algorithm policy](../../architecture/profile-model-and-algorithm-policy.md), [platform interoperability strategy](../../architecture/platform-interoperability.md), and [PDF engine boundary](../../architecture/pdf-engine-boundary.md).  
**Repository baseline:** Phase 2 PDF/CMS foundations merged in PR #6.

## 1. Goal

Implement PAdES Baseline B-B signing and verification using standard PDF signature dictionaries, detached CMS SignedData, one SignerInfo, the ETSI.CAdES.detached SubFilter, a certificate-bound signer identity, and public Majik Signature / Majik Key capabilities.

Phase 3 must not implement timestamps, revocation-data augmentation, archival timestamps, arbitrary hybrid signatures, or platform-compatibility claims that have not been tested.

## 2. Non-negotiable constraints

- Sign the universal DER SET encoding of CMS signed attributes, not Majik's native canonical payload.
- Use one CMS SignerInfo per PAdES PDF signature.
- Embed the exact DER signer certificate and bind it through signingCertificateV2 and SignerIdentifier.
- Keep private-key custody in Majik Key and signature operations in a registered public Majik Signature handler.
- Require matching key lifecycle status, algorithm OID/parameters, certificate SPKI, and key material before mutating the PDF.
- Verify the produced signature against the supplied certificate before embedding it.
- Prepare and save PDF signatures incrementally. Never rewrite an earlier signed revision.
- Keep certificate trust separate from cryptographic validity. Embedded certificates are not trust anchors.
- Require explicit trust anchors, validation time, and an injected TrustProvider for path validation.
- Require explicit verification providers and external-algorithm policy; do not silently enable third-party algorithms or downgrade.
- Fail closed on unsupported profile levels and AlgorithmIdentifier parameters.
- Do not add CI workflows unless explicitly requested.
- Do not mark this stage Complete without execution logs, real-PDF evidence, and independent validator results.

## 3. Scope and implementation decisions

### X.509 provider

Add `NodeX509CertificateProvider` using Node's X509Certificate parser and the bounded first-party DER codec. Return metadata needed for algorithm eligibility and CMS SignerIdentifier creation: serial number, issuer Name DER, validity, BasicConstraints CA status, public-key OID/parameters, raw subject public key bytes, KeyUsage, and SubjectKeyIdentifier. Reject unknown critical extensions and malformed or unsupported critical structures.

The provider does not create a CA, build trust paths, fetch OCSP/CRL data, or implicitly trust certificates. Its tests use a real DER Ed25519 certificate fixture.

### B-B CMS construction

Create the required contentType, messageDigest, and signingCertificateV2 signed attributes. Hash the exact ByteRange bytes using the selected algorithm mapping's CMS digest. For Ed25519 signed attributes, RFC 8419 requires SHA-512 as SignerInfo.digestAlgorithm and messageDigest. The signingCertificateV2 hash is a separate SHA-256 hash over the exact DER certificate bytes and uses the default SHA-256 ESSCertIDv2 encoding.

Encode signedAttrs as a universal DER SET for the signature operation. Store the same attributes using the implicit [0] encoding inside SignerInfo. Create detached id-data SignedData with one SignerInfo and the signer certificate.

### Signing

Before calling PdfBackend:
- Validate profile B-B, input types, certificate validity, non-CA end-entity status, supported critical extensions, and signing KeyUsage.
- Resolve the key from Majik Key's authoritative registry.
- Require the registered Majik Signature low-level handler and the corresponding adapter provider.
- Confirm the CMS signature AlgorithmIdentifier, SPKI AlgorithmIdentifier, digest mapping, B-B eligibility, and certificate/key match.
- Reserve the incremental PDF signature dictionary with a fixed-size Contents placeholder.

Sign the universal DER SET of signedAttrs, immediately verify the result against the certificate public key, construct CMS, validate its PAdES structure, then embed CMS without changing PDF offsets.

### Verification

Inspect all PDF signatures and process each signed revision independently. Validate ByteRange, CMS structure, mandatory attributes, signingCertificateV2 hash, SignerIdentifier-to-certificate binding, AlgorithmIdentifier policy, digest equality, and signature value using a matching explicit provider.

Report PDF integrity, cryptographic signature validity, certificate path, revocation, timestamp, PAdES profile conformance, and later document revisions as separate dimensions. The overall status describes cryptographic/PAdES validity; it does not collapse certificate trust into a single boolean.

## 4. Tasks and acceptance

### Task A — X.509 parsing

- [x] Implement bounded DER certificate parsing and X509Certificate metadata inspection.
- [x] Extract issuer Name DER, positive serial, SPKI algorithm/public-key bytes, validity, KeyUsage, and SubjectKeyIdentifier.
- [x] Add a real DER certificate fixture and tests for parsing, key matching, malformed DER, and size bounds.
- [ ] Test multiple valid certificate profiles and critical/unsupported X.509 extensions.
- [ ] Verify public-key extraction against independent X.509 tooling.

### Task B — B-B signer eligibility and CMS generation

- [x] Resolve the selected KeyId through the Majik Key registry and check lifecycle state/purpose.
- [x] Require the registered Majik Signature handler, exact CMS/X.509 mapping, and B-B/SHA-256 eligibility.
- [x] Check signer certificate validity, KeyUsage, and certificate/public-key matching.
- [x] Build contentType, messageDigest, and signingCertificateV2.
- [x] Encode signedAttrs as a universal DER SET and sign with the low-level SignatureProvider.
- [x] Verify the signature output with the supplied certificate public key before PDF embedding.
- [x] Construct detached SignedData with exactly one SignerInfo and the signer certificate.
- [ ] Execute real Majik Key/Majik Signature signing against a certificate generated from that exact key.

### Task C — PDF embedding

- [x] Route signature preparation and Contents embedding through PdfBackend.
- [x] Keep fixed ByteRange/Contents semantics owned by MajikPAdES.
- [ ] Execute real LibPDF-backed B-B signing against unsigned PDFs from independent producers.
- [ ] Verify exact ByteRange offsets, CMS Contents encoding/padding, xref/trailer chain, and prior-revision hash preservation.
- [ ] Test existing signatures, multiple revisions, DocMDP/FieldMDP, encryption, and malformed PDF boundaries.

### Task D — B-B verification

- [x] Validate PDF ByteRange digest and CMS structural requirements.
- [x] Locate the exact signer certificate through signingCertificateV2.
- [x] Bind SignerIdentifier to issuer/serial or SubjectKeyIdentifier.
- [x] Enforce exact signature AlgorithmIdentifier matching with an explicit SignatureProvider.
- [x] Verify the signature value using the embedded signer certificate public key.
- [x] Provide caller-driven trust validation with explicit anchors and validation time.
- [x] Keep revocation and timestamp statuses distinct and unasserted in B-B.
- [ ] Add third-party-generated PDF fixtures and verify each supported provider/algorithm.

### Task E — reports, tests, package and documentation

- [x] Add structured independent verification statuses and diagnostics.
- [x] Add service tests for a B-B sign/verify path, signed-byte tampering, certificate/key mismatch, and unsupported higher profiles.
- [x] Export B-B service/evaluator and X.509 provider from the root entry point.
- [x] Update package smoke checks, checklist, roadmap, master plan, README, interoperability matrix, and Phase 3 status.
- [ ] Run the clean install, type-safety, typecheck, tests, build, package smoke, and aggregate check.
- [ ] Inspect emitted JavaScript and declaration output.
- [ ] Complete independent validator and cross-platform evidence.

## 5. Verification commands

Run from a clean checkout on Node.js 22.12.0 or later:

    npm ci
    npm run type-safety
    npm run typecheck
    npm test
    npm run build
    npm run package:smoke
    npm run check

These commands have not been executed in the authoring session. Do not convert them to passing checklist items until their actual output is captured.

## 6. Definition of done

Stage 3 is complete only when:
1. All package verification commands pass from a clean install.
2. Real Majik Key/Majik Signature signing and verification pass with a matching X.509 certificate.
3. Real LibPDF-backed signing preserves earlier revisions and has validated ByteRange/Contents/xref/trailer structure.
4. Third-party B-B signatures can be verified through explicit providers for every advertised algorithm.
5. Majik-created and third-party PDFs pass exact-version bidirectional tests in Adobe Acrobat/Reader, LibreOffice, DSS, and an independent validator covering ETSI EN 319 142-1 V1.3.1.
6. The interoperability matrix contains the exact algorithm/profile/product/build/OS/results and limitations.
7. Remaining inherited Phase 2 parser-resource and independent ASN.1/CMS vector risks are mitigated and recorded.

Until then, this plan describes an implementation submission, not a completed PAdES-conformance milestone.
