# Architecture and Standards

This document describes the stable design boundaries of MajikPAdES. It consolidates the architecture, standards, profile-policy, interoperability, and security notes previously spread across implementation-status and design files.

## 1. System overview

MajikPAdES is the PDF/CMS/PAdES layer in the Majik ecosystem:

| Responsibility | Owner |
| --- | --- |
| Key identity, key lifecycle, and private-key custody | Majik Key |
| Low-level signature and verification handlers | Majik Signature |
| X.509, PKIX, DER/PEM, PKCS #10, and certificate-path validation | MajikX509 |
| PDF signature dictionaries, ByteRange, CMS/PAdES rules, and profile orchestration | MajikPAdES |
| PDF object parsing, form handling, and incremental serialization | LibPDF through the isolated adapter |
| Certificate issuance | An external certificate authority |
| Certificate-path, revocation, and trust decisions | Explicit caller-provided trust and validation providers |
| Timestamp acquisition | A configured RFC 3161 timestamp authority provider |

The package uses public APIs from Majik Key, Majik Signature, and MajikX509. It does not duplicate their key registries, raw signing handlers, ASN.1/X.509 parser, PKCS #10 encoder, or PKIX path validator. The MajikX509 adapters under `src/adapters/majik-x509/` translate the upstream certificate and trust APIs into the provider contracts used by the PAdES services. See [MajikX509 integration](MAJIKX509_INTEGRATION.md) for the adapter and trust boundaries.

## 2. Signing model

A PAdES signature is a standard PDF signature dictionary containing CMS/CAdES SignedData in its `/Contents` entry. The covered PDF bytes are described by `/ByteRange`; new signatures and later validation updates are appended through incremental PDF revisions.

For new signatures the expected SubFilter is `ETSI.CAdES.detached`. The signed payload is defined by the PDF ByteRange and the applicable CMS/PAdES rules. It is not Majik Signature's native MJKSIG canonical payload or envelope.

Each PDF signature contains one CMS `SignerInfo`. Separate signers or separate standalone algorithm components are represented by separate PDF signatures in separate revisions; they must not be represented by adding multiple SignerInfo entries to one PDF signature.

The high-level facade normalizes the caller's PDF and certificate inputs, resolves an eligible key/handler/certificate combination, delegates to the baseline service, and returns the resulting PDF bytes and signature metadata.

## 3. Protocol and package versions

The public facade is `MajikPAdES`. Its default registry is `PADES_PROTOCOL_REGISTRY`, which contains the current versioned handler. Applications can construct a facade with an explicit protocol version and registry when they need a controlled protocol selection.

Keep these version numbers distinct:

- **Package version:** npm SemVer for distribution.
- **Protocol version:** API and behavior contract selected by the facade.
- **ETSI edition:** published standard version used for profile and algorithm-policy evaluation.

A change to package SemVer does not automatically authorize rewriting historical protocol behavior or changing the ETSI edition for an existing protocol.

## 4. PAdES profiles

The package exposes four built-in ETSI baseline profile identifiers:

| Identifier | Meaning |
| --- | --- |
| `B-B` | Baseline signature. |
| `B-T` | Baseline signature with a validated signature timestamp. |
| `B-LT` | Long-term validation material embedded in the document. |
| `B-LTA` | Archival protection using document timestamps. |

The built-in profile descriptors target ETSI EN 319 142-1 V1.3.1 (2026-11). The descriptors are immutable and exported through the root package and the `/profiles` subpath.

The profile names are document-conformance levels, not cryptographic algorithm presets. Higher levels build on the earlier evidence requirements. A timestamp, certificate list, or DSS entry by itself does not prove conformance. The validator must check the requirements for the selected edition, including document revisions, signature evidence, validation material, and timestamp evidence.

The high-level one-signature API accepts B-B and B-T options. Long-term validation and archival operations are exposed through the lower-level services and provider contracts.

## 5. Algorithm capability policy

MajikPAdES does not maintain an independent permanent allowlist of signing algorithms. A signing capability is derived from all of the following:

1. Majik Key identifies the key slot as an implemented signature algorithm with an eligible lifecycle status.
2. Majik Signature supplies a matching low-level signature handler.
3. MajikPAdES has a standards-defined CMS and X.509 mapping with the required AlgorithmIdentifier parameters.
4. The certificate public key exactly matches the selected Majik Key public key and is suitable for signing.
5. The selected algorithm, parameter set, digest, hybrid construction, and profile are permitted by the configured ETSI policy.

Stable algorithms are considered by default. Experimental algorithms require explicit opt-in and still must pass every other gate. Reserved, unsupported, non-signature, and unimplemented key identifiers are not signing capabilities. An identifier being present in `KeyId` does not prove that it is usable for PAdES.

The initial policy baseline recorded by the implementation is ETSI TS 119 312 V2.2.1 (2026-12). Recheck the official published edition and applicable policy before each release. Do not silently apply a new standards edition to an existing protocol version.

### RFC 10073 composite signatures

The Majik Key and Majik Signature public APIs expose dedicated RFC 10073 composite key identifiers and handlers. The current PAdES policy mapping permits ML-DSA-65 + ECDSA P-256 (OID `1.3.6.1.5.5.7.6.45`) through the normal single-signature API when the account contains the dedicated composite key and the signer certificate contains the matching composite SubjectPublicKeyInfo. Consult `package.json` and `package-lock.json` for the dependency ranges and exact resolved versions used by a checkout; this architecture guide intentionally avoids pinning upstream package versions.

That operation is one composite signature, one CMS `SignerInfo`, and one PDF signature. The ML-DSA-44 + Ed25519 (OID `.39`) and ML-DSA-65 + Ed25519 (OID `.48`) composites remain recognized for parsing/verification but are not currently authorized for PAdES signing by the policy mapping.

### Ed25519 + ML-DSA-65 two-signature workflow

The `signHybrid()` workflow uses two standalone key slots in one Majik Key account and two matching certificates. It appends the Ed25519 PAdES signature first, then the ML-DSA-65 PAdES signature in a later incremental revision. Each PDF signature contains one CMS `SignerInfo`. The final hybrid result is valid only when both component signatures verify.

This orchestration profile is not the RFC 10073 composite algorithm and does not use the composite OIDs.

## 6. Certificate enrollment and signer binding

Majik Key is not a certificate authority. It controls signing keys and provides proof-of-possession operations; it does not create a CA issuer identity, serial number, validity interval, CA signature, or trust chain.

MajikPAdES exposes a convenience CSR API that delegates PKCS #10 construction, DER encoding, PEM presentation, SPKI mapping, and proof-of-possession signing to MajikX509. Majik Signature supplies the raw signing operation while Majik Key retains custody of the private key. The request contains the selected public key, subject name, requested KeyUsage, and proof of possession. The CA decides whether to issue the certificate and which extensions to include.

For hybrid signing, create a separate CSR and obtain a separate matching certificate for each standalone key. `signerFromKey()` checks the component certificate algorithms, signing KeyUsage, end-entity status, and exact public-key correspondence before returning an ephemeral in-memory signer handle. The handle does not contain exported private-key bytes; locking the account prevents further signing operations through it.

Certificate issuance and certificate trust are separate. A successfully bound certificate is not automatically trusted by a relying party.

## 7. Verification and trust

Verification reports distinct dimensions rather than collapsing them into a single trust statement:

- PDF integrity and ByteRange coverage.
- CMS cryptographic signature validity.
- Certificate path and trust.
- Revocation.
- Timestamp validation.
- PAdES profile conformance.
- Post-signature document modifications.

The `overall` field represents the cryptographic/PAdES result. It does not replace the certificate-path or revocation fields.

Applications must provide explicit trust anchors and a trust provider when certificate trust is required. Embedded certificates are not trust anchors. `MajikX509TrustProvider` adapts MajikX509's RFC 5280 path validator and accepts caller-selected path policy, signature policy, resource bounds, and revocation verifier. It performs no system trust-store lookup or network retrieval. Applications remain responsible for acquiring intermediates and CRL/OCSP evidence and for supplying an evidence verifier when revocation is required. Unknown revocation status is not good status.

RFC 3161 timestamp tokens are validated as cryptographic and trust evidence. A transport response alone does not prove that the token is valid or that the TSA is trusted.

## 8. PDF engine boundary

The package defines its own `PdfBackend` contract. Third-party LibPDF-specific types are confined to `src/adapters/libpdf-core/`.

LibPDF is responsible for PDF syntax parsing, cross-reference/object handling, AcroForm fields/widgets, and incremental serialization. MajikPAdES remains responsible for:

- Signature dictionary policy and PAdES SubFilter.
- ByteRange and Contents reservation/validation.
- ASN.1 and CMS encoding/validation.
- Algorithm eligibility, certificate binding, and cryptographic provider selection.
- PAdES profile conformance and trust evidence interpretation.

The package declares `@libpdf/core` as a direct runtime dependency. It is loaded lazily by the adapter when the PDF backend is created. Applications should not depend on LibPDF-specific objects in their own integration code; use the public MajikPAdES interfaces instead.

## 9. Resource limits and residual parser risk

The implementation applies package-owned bounds to PDF, ASN.1, CMS, X.509, DSS, collection, stream, timestamp, and transport inputs. Representative ceilings include:

| Input | Package ceiling |
| --- | ---: |
| PDF document bytes | 64 MiB |
| PDF indirect objects | 100,000 |
| PDF pages | 10,000 |
| PDF signatures/document timestamps | 256 each |
| PDF signature Contents | 16 MiB |
| ASN.1 input bytes | 16 MiB |
| ASN.1 nesting depth / nodes | 64 / 100,000 |
| General collection entries | 4,096 |
| Async stream chunks | 65,536 |
| X.509 certificate bytes | 1 MiB |
| TSA response bytes | 16 MiB |
| TSA timeout | 120,000 ms |

These are maximum package limits, not recommended application defaults. A deployment may select stricter limits where the relevant API exposes them.

**Important:** the current public LibPDF API used by the adapter does not expose pre-allocation parser-memory, decoded-stream allocation, or decompression-ratio quotas. Input-byte caps and post-parse object/page checks do not prove complete protection against every decompression or allocation bomb. Do not treat MajikPAdES as a sandbox for hostile PDF parsing. Use an appropriate process or worker isolation boundary for untrusted documents when required.

The adversarial test suite is targeted coverage, not proof that all parser attacks have been eliminated. Parser fuzzing and external validation evidence remain necessary.

## 10. Pure utility boundary

The `/utils` package subpath is a convenience API over canonical core behavior. It does not duplicate the PDF, CMS, ASN.1, cryptographic, or profile implementations.

Pure helpers provide bounded byte operations, file input normalization, parsing/encoding helpers, immutable inspection snapshots, and upgrade planning. Utilities do not unlock keys, reach a network, retrieve TSA/OCSP/CRL data, discover trust roots, mutate PDF revisions, or read an ambient clock. Effectful work belongs in services and injected providers.

## 11. Standards baseline

The implementation records the following standards as its initial design and policy references. The presence of a reference does not mean that every optional feature or algorithm combination is implemented or independently validated.

### PAdES, PDF, CMS, and CAdES

- ETSI EN 319 142-1 V1.3.1 (2026-11): PAdES building blocks and baseline profiles.
- ETSI EN 319 122-1 V1.3.1: CAdES building blocks and baseline signatures.
- ETSI EN 319 102-1 V1.4.1: AdES signature creation and validation procedures.
- ISO 32000-1:2008: PDF 1.7 document model.
- ISO 32000-2:2020: PDF 2.0 document model.
- RFC 5652: Cryptographic Message Syntax.
- RFC 6211: CMS Algorithm Identifier Protection Attribute.

### Algorithms, certificates, and composite signatures

- ETSI TS 119 312 V2.2.1 (2026-12): cryptographic suites and algorithm policy.
- NIST FIPS 204: ML-DSA.
- NIST FIPS 205: SLH-DSA.
- RFC 2986: PKCS #10 certificate signing requests.
- RFC 5280: X.509 PKI certificates and CRLs.
- RFC 8410: Ed25519 and related X.509 algorithm identifiers.
- RFC 8419: EdDSA in CMS.
- RFC 9881: ML-DSA algorithm identifiers for X.509.
- RFC 9882: ML-DSA in CMS.
- RFC 10073: composite ML-DSA algorithms for X.509/PKIX.
- RFC 10082: composite ML-DSA algorithms for CMS.

### Timestamps and revocation

- RFC 3161: Time-Stamp Protocol.
- RFC 5816: ESSCertIDv2 and SHA-256 certificate identifiers.
- RFC 6960: Online Certificate Status Protocol.
- RFC 5280: certificate path and CRL validation.

Check official standards publications before releases. Distinguish published standards from drafts, work items, and vendor-specific documentation. A new edition must be adopted through an explicit protocol/policy decision and tests; do not silently reinterpret existing documents under a later edition.

## 12. Interoperability evidence

The repository includes a real-PDF lifecycle harness and an optional bidirectional pyHanko interoperability workflow. The E2E harness is documented in [test/e2e/README.md](../test/e2e/README.md).

Do not make a broad "works with PDF readers" claim. Record every external test with:

- Validator/product and exact version.
- Operating system and PDF version.
- PAdES profile and ETSI edition.
- Signature algorithm, digest, OID, and parameters.
- Test direction: MajikPAdES-created PDF validated externally, or third-party-created PDF validated by MajikPAdES.
- Trust configuration and result for cryptographic validity, certificate path, revocation, timestamps, and profile conformance.

A self-generated PDF verified only by MajikPAdES is not independent interoperability evidence. Keep external product support claims limited to the exact tests that have passed.
