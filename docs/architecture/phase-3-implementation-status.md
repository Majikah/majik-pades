# Phase 3 Implementation Status — PAdES Baseline B-B

**Status:** Source implementation submitted in PR #7. Phase 3 is not complete: clean-install/runtime execution, real PDF integration, real Majik credential testing, and independent-validator evidence remain open.

**Standards target:** ETSI EN 319 142-1 V1.3.1 (2026-11), using detached CMS/CAdES SignedData and the `ETSI.CAdES.detached` PDF SubFilter.

**Implementation baseline:** Phase 2 source merged in PR #6. Its PDF parser-resource, fixture, revision-preservation, and independent ASN.1/CMS vector gates remain open and are still prerequisites for release readiness.

## Delivered in source

### X.509 certificate inspection

`NodeX509CertificateProvider` uses Node.js X.509 parsing plus the bounded first-party DER codec. It extracts:
- Subject and issuer names.
- Positive certificate serial number.
- SubjectPublicKeyInfo AlgorithmIdentifier and raw subject public-key bytes.
- NotBefore / NotAfter validity and BasicConstraints CA status.
- KeyUsage and SubjectKeyIdentifier; unknown critical extensions are rejected.
- DER-encoded issuer Name, used by CMS issuerAndSerialNumber.

Certificate input is bounded to 1 MiB with bounded DER parsing. The provider does not build trust paths, fetch revocation information, or trust embedded certificates.

A real DER Ed25519 test certificate is included under `test/fixtures/certificates/ed25519-signer.der`. It is a test fixture only and does not establish a production identity, trust chain, or signing-key association.

### B-B signing

`PAdESBaselineService.sign()` currently implements B-B only:
1. Validate the PDF input and selected B-B profile.
2. Parse the supplied signer certificate and require a currently valid non-CA end-entity certificate with digitalSignature or contentCommitment KeyUsage and no unsupported critical extensions.
3. Resolve the selected key from Majik Key; require implemented stable status, or explicit experimental opt-in.
4. Require the registered Majik Signature low-level handler and matching provider identity.
5. Require exact CMS/X.509 AlgorithmIdentifier mapping, B-B eligibility, the algorithm-selected CMS digest mapping (SHA-512 for Ed25519 under RFC 8419), and certificate/public-key match. signingCertificateV2 separately uses SHA-256.
6. Prepare an incremental PDF signature revision through `PdfBackend`.
7. Hash the exact two ByteRange-covered PDF byte segments with the digest selected by the registered algorithm mapping. For Ed25519 CMS signed attributes, RFC 8419 requires SHA-512; the signingCertificateV2 certificate hash remains SHA-256.
8. Create contentType, messageDigest, and signingCertificateV2 signed attributes.
9. Encode the signed attributes as the universal DER SET and pass those exact bytes to the Majik Signature provider.
10. Verify the returned signature against the certificate public key before embedding.
11. Create detached CMS SignedData with exactly one SignerInfo and the signer certificate.
12. Embed the DER CMS value into the fixed-size PDF Contents placeholder without changing offsets.

The V1 mapping currently authorizes standalone Ed25519 for the B-B path. Its CMS digest is SHA-512 as required by RFC 8419, while signingCertificateV2 uses SHA-256. ML-DSA mappings remain registered for parsing/identification but do not gain standalone signing eligibility. No arbitrary hybrid construction or algorithm downgrade is introduced.

### B-B verification

`PAdESBaselineService.verify()` inspects each PDF signature and:
- Validates the exact ByteRange coverage and hashes only the bytes signed by that revision.
- Decodes padded CMS Contents and validates detached id-data, one SignerInfo, required signed attributes, and the configured DER structure policy.
- Finds the embedded signer certificate by the SHA-256 hash in signingCertificateV2.
- Binds the CMS SignerIdentifier to that certificate's issuer/serial or SubjectKeyIdentifier.
- Resolves the exact CMS signature AlgorithmIdentifier against a registered Majik mapping or an explicitly caller-permitted external algorithm.
- Verifies the DER signed-attribute SET with a caller-supplied SignatureProvider and the embedded certificate public key.
- Optionally invokes the injected TrustProvider only when caller-supplied trust anchors and validation time are provided.

The result reports PDF integrity, cryptographic signature validity, certificate-path status, revocation status, timestamp status, profile conformance, document modifications, and an overall cryptographic/PAdES status separately.

## Security and interoperability boundaries

- An embedded certificate is never treated as a trust anchor.
- Certificate-path validation requires an injected TrustProvider, explicit trust anchors, and an explicit validation time.
- Revocation is not evaluated in B-B. The report marks this as unsupported/not evaluated.
- B-B does not assert trusted time. RFC 3161 signature timestamps belong to Stage 4 / B-T.
- Verification requires explicitly supplied signature providers. Third-party algorithms require an explicit `additionalPermittedAlgorithms` policy and a matching provider; the code does not silently enable RSA/ECDSA or infer ETSI eligibility from an OID.
- A valid cryptographic signature and B-B structure do not, by themselves, establish certificate trust or independent standards conformance.
- Later PDF revisions are reported separately; this B-B implementation does not yet make a full DocMDP policy determination for subsequent updates.
- The default LibPDF adapter still has the parser-internal decompression/allocation risk documented by the Phase 2 PDF engine boundary. Strict parsing and an input-size limit are not complete hostile-input isolation.

## Verification record

The authoring session could create the source, fixtures, tests, and documentation through the GitHub repository interface, but did not execute the package commands in a clean checkout. No passing test/build result is claimed.

| Check | Status |
|---|---|
| `npm ci` on Node.js 22.12.0+ | Not run |
| `npm run type-safety` | Not run |
| `npm run typecheck` | Not run |
| `npm test` | Not run |
| `npm run build` | Not run |
| `npm run package:smoke` | Not run |
| `npm run check` | Not run |
| Real @libpdf/core PDF signing/verification fixtures | Not run |
| Real Majik Key + Majik Signature credential flow | Not run |
| Adobe Acrobat/Reader interoperability | Not tested |
| LibreOffice interoperability | Not tested |
| DSS 6.5.1 interoperability | Not tested |
| Independent validator for ETSI V1.3.1 | Not tested |

No CI workflow was added.

## Remaining Phase 3 acceptance gates

1. Execute all package verification commands on Node.js 22.12.0+ from a clean `npm ci` checkout and resolve every failure.
2. Run real PDF fixtures through the pinned LibPDF adapter. Validate xref/trailer chains, ByteRange offsets, Contents capacity, and old-revision hashes.
3. Exercise signing with a real Majik Key account, matching X.509 certificate, and registered Majik Signature handler.
4. Add and run third-party B-B verification fixtures with explicitly registered public-key providers.
5. Validate Majik-generated and third-party-generated B-B PDFs in both directions using exact application/validator builds and the target ETSI edition.
6. Record every tested profile/algorithm/product/OS/version/result in `docs/architecture/interoperability-matrix.md`.
7. Complete inherited Phase 2 parser-resource, real-PDF, and independent ASN.1/CMS vector gates.

Until these gates are evidenced, Phase 3 remains an implementation submission, not a completed standards-conformance milestone or interoperability claim.
