# MajikPAdES Architecture Design Specification

**Status:** Approved architecture — Phase 0 design baseline  
**Date:** 2026-12-28  
**Scope:** Documentation and architecture only; no product implementation is included in this specification PR.

## 1. Intent

MajikPAdES will provide standards-compliant PDF signing and validation for the Majik ecosystem. It must produce PDF digital signatures that use the PDF signature model, CMS/CAdES SignedData, and ETSI PAdES baseline profiles so that independent PAdES validators can process the resulting documents.

The library will reuse Majik's existing cryptographic capabilities without inheriting the native Majik Signature envelope. A PDF signature is calculated over the PDF revision's ByteRange and CMS signed attributes. Majik's canonical payload, signature attestation, native CBOR envelope, and custom PDF trailer are not substitutes for these standard inputs.

The intended users are applications that need to sign agreements, forms, invoices, and other PDFs while retaining Majik's algorithm-agile signing and key-management model.

## 2. Goals

1. Generate PAdES baseline B-B PDF signatures using the standardized PDF signature dictionary and CMS/CAdES SignedData.
2. Validate PAdES signatures created by Majik and, as supported algorithm providers are added, signatures created by other implementations.
3. Add B-T timestamping, B-LT validation data, and B-LTA archival timestamp support in separate, testable milestones.
4. Reuse public low-level signing and verification APIs from Majik Signature.
5. Reuse Majik Key for Majik key identity, availability, and key custody without persisting a second copy of private keys.
6. Support standard classical and post-quantum algorithm identifiers, with a path to standardized composite algorithms.
7. Preserve prior PDF revisions through incremental updates and validate document modification permissions.
8. Keep Majik protocol/API versioning separate from the standardized PAdES wire format.
9. Provide structured verification reports that distinguish integrity, cryptographic validity, trust, time evidence, revocation, and profile conformance.

## 3. Non-goals

- Replacing or changing the native MJKSIG/MJKSMAP formats.
- Embedding Majik's proprietary canonical payload or a custom Majik signature trailer as a PAdES signature.
- Issuing X.509 certificates, operating a CA, or implementing a general-purpose PKI product. Certificate issuance belongs in a separate MajikX509/PKI component.
- Inventing a private CMS attribute, algorithm OID, composite encoding, or PDF SubFilter for Majik-only use.
- Treating multiple CMS SignerInfo entries as a way to combine algorithms inside one PAdES PDF signature.
- Claiming that every commercial PDF validator supports every post-quantum or composite algorithm merely because its ASN.1 encoding is standardized.
- Claiming legal qualification, certificate trust, signer identity assurance, or regulatory compliance without the relevant trust service, certificate policy, validation evidence, and jurisdictional review.

## 4. Approaches considered

### A. Use the high-level Majik Signature API

This would call Majik Signature's normal signing operation and attempt to put its result into a PDF. It is rejected because that API signs Majik's own canonical payload and produces a Majik-specific envelope, neither of which is the CMS signed-attributes signature required by PAdES.

### B. Reuse Majik Signature's public low-level primitives (selected)

MajikPAdES implements its own PDF, CMS, PAdES profile, timestamp, and validation orchestration. It uses public low-level Majik Signature handlers for supported algorithm operations, and Majik Key for the corresponding key material. It exposes provider interfaces so additional standards algorithms and hardware-backed signers can be integrated without changing PDF/CMS code.

This keeps cryptographic primitives in one authoritative library while allowing PAdES to sign the exact standards-defined bytes.

### C. Copy or extract cryptographic primitives into a new shared core

This would either duplicate cryptographic code or require a separate foundational package before MajikPAdES can begin. It is rejected for the initial architecture because Majik Signature already exports the required handler contracts and algorithm registry. A future shared-core refactor can be considered only if multiple packages demonstrate a real need.

## 5. Repository findings and integration boundary

The inspected Majik Signature repository identifies version 2.3.0 and exports public low-level interfaces including SignatureHandler, SignatureHandlerRegistry, SIGNATURE_HANDLER_REGISTRY, SignatureValidator, algorithm resolution, and signature algorithm types from its package entrypoint.

The low-level handler contract signs a caller-supplied Uint8Array message with a caller-supplied private key and verifies a supplied message/signature/public-key tuple. These operations can sign CMS signed attributes directly.

Majik Signature's high-level V2 operation is not appropriate for PAdES signing. It builds and signs the native Majik payload and creates a Majik record. MajikPAdES must not invoke that operation when creating CMS SignerInfo.signature.

Majik Key exposes algorithm-specific public/private key access through getPublicKey(KeyId) and getPrivateKey(KeyId). Private-key access requires an unlocked key. The PAdES provider must request key bytes only when signing, must not cache them, and must delegate temporary-copy handling to the cryptographic handler.

The existing Majik Signature custom PDF embedding handler is a native Majik attachment mechanism, not a PDF signature dictionary. It remains outside this library's PAdES implementation and must not be adapted or renamed as PAdES.

### Dependency decision

- Declare @majikah/majik-signature as a peer dependency, with a development dependency for tests.
- Declare @majikah/majik-key as a peer dependency, with a development dependency for tests.
- Target the public API surface only. Do not import package-internal paths.
- Keep the PDF parser/writer and ASN.1 codec behind internal interfaces. Select concrete dependencies in an implementation spike that proves incremental-update preservation, DER correctness, browser/Node compatibility, and size limits.
- Do not add a second cryptographic primitive library for algorithms already supplied by Majik Signature.

The initial package will follow the Majik Signature TypeScript/ESM conventions: Node.js 22.12.0 or later, strict TypeScript, explicit public exports, JSDoc, and Vitest. Keep cryptographic and document orchestration core modules byte-oriented and runtime-neutral: use Uint8Array and injected I/O/provider interfaces, and do not couple core modules directly to Node.js APIs. Browser support is a target only where the selected PDF/ASN.1 backends and the Majik Key integration pass browser-specific tests. Exact dependency versions will be pinned when implementation begins.

### Mandatory strong-typing standard

Strong typing is a design invariant, not a style preference:

- Explicit \`any\` is prohibited throughout production source, tests, and public declarations.
- Inferred/implicit \`any\` is prohibited. Compiler settings must retain \`strict: true\` and explicitly retain \`noImplicitAny: true\`.
- Type inference is allowed only when TypeScript resolves a concrete non-\`any\` type. Public contracts and adapter/callback boundaries must expose explicit parameter and return types.
- Use \`unknown\` for untrusted external values and narrow it with runtime validation. Do not replace missing domain types with \`any\`.
- The package must enforce this rule with an automated TypeScript compiler-API check over \`src/\` and \`test/\`, in addition to the strict typecheck.
- No implementation task may be marked complete while these checks are disabled, bypassed, or failing.


## 6. Standards baseline

The initial standards target is:

- ETSI EN 319 142-1 V1.3.1 (2026-11): PAdES building blocks and baseline profiles.
- ISO 32000-1 and ISO 32000-2: PDF signature dictionaries, ByteRange, incremental revisions, DSS, VRI, and document timestamps.
- ETSI EN 319 122-1 V1.3.1 (2023-06): CAdES attributes used inside the CMS SignedData object.
- RFC 5652: CMS SignedData, SignerInfo, signed attributes, certificates, and countersignature structures.
- RFC 8410: Ed25519/Ed448 identifiers in X.509.
- RFC 8419: EdDSA use in CMS.
- RFC 9881 and RFC 9882: ML-DSA in X.509/PKIX and CMS.
- RFC 10073 and RFC 10082 (November 2026): Composite ML-DSA for X.509/PKIX and CMS.
- ETSI TS 119 312 V2.2.1 (2026-12): pinned cryptographic-suite policy baseline.
- RFC 3161: trusted timestamp protocol.
- RFC 5280: X.509 certificate and certification-path validation baseline.

For new PDF signatures, the default PDF signature SubFilter is ETSI.CAdES.detached. ETSI EN 319 142-1 requires DER-encoded SignedData in the PDF signature dictionary's Contents entry, one SignerInfo in each PAdES PDF signature, and ByteRange coverage of the entire PDF revision being signed except for the Contents space, with no unmapped bytes. The current specification also says that MD5 and SHA-1 must not be used for new signatures in PDF 2.0 documents; legacy algorithms are verification-only.

The four baseline levels are:
- B-B: baseline signed and unsigned attributes at signature creation.
- B-T: a trusted timestamp proving the signature existed at a given time.
- B-LT: validation material needed to validate the signature is incorporated into the document.
- B-LTA: document timestamps preserve the long-term availability and integrity of validation material.

The initial algorithm-policy baseline is ETSI TS 119 312 V2.2.1 (2026-12). The current published AdES creation/validation procedure reference is ETSI EN 319 102-1 V1.4.1 (2024-06), and the current published CAdES reference is ETSI EN 319 122-1 V1.3.1 (2023-06). Draft revisions are tracked but are not treated as published normative standards. The standards reference document under docs/standards/ is the repository's maintained source list. Exact requirements for each level must be implemented from the current normative edition, not inferred from this summary.

## 7. Protocol model and versioning

PAdES is an established standards format, not a Majik-owned wire protocol. MajikPAdES must not place a proprietary protocol version field into PDF signature dictionaries, CMS SignedData, or signed attributes.

Majik's own versioned protocol handler governs the implementation's orchestration, profile policy, algorithm mapping, supported PDF revisions, and public API contract.

- The package starts with MAJIK_PADES_PROTOCOL_VERSION = 1.
- The public facade is MajikPAdES.
- The immutable versioned implementation is MajikPAdESV1 under src/protocol/v1/.
- A protocol-handler interface and registry mirror the versioned-handler pattern used by Majik Signature.
- V1 maps to the selected ETSI EN 319 142-1 edition and the supported ISO PDF signature model.
- Future protocol versions may add standards editions, profile requirements, or new algorithm mappings. Existing V1 verification behavior remains available for old documents.
- Package SemVer is independent of the Majik PAdES protocol version and the ETSI document version. The three version axes must be recorded separately.

## 8. Cryptographic design

### 8.1 Provider interface

Core CMS/PDF code consumes a provider contract, not private-key bytes or a specific Majik Key object. The provider exposes the selected algorithm identifier and performs sign/verify operations over exact byte sequences.

The Majik Signature adapter resolves the public exported SignatureHandler for a Majik Key algorithm. The Majik Key adapter obtains the public key and retrieves private bytes only at operation time, after checking that the key is unlocked. It must not persist private material or use Majik's high-level signed-payload API.

A certificate's SubjectPublicKeyInfo algorithm and public key must match the configured signer provider. Signing must fail before modifying the input document when they do not match.

A separate provider registry is required for algorithms that are not currently implemented by Majik Signature, such as common RSA/ECDSA signatures found in third-party PDFs. Such algorithms may be supplied by a vetted WebCrypto, native, or external provider. If no provider is registered, verification returns unsupported/indeterminate; it must not guess or fall back.

### 8.2 Input to the signing operation

The PDF ByteRange digest is placed into the CMS message-digest signed attribute. CMS signed attributes are then encoded as required by CMS and PAdES. The cryptographic signer signs the DER-encoded signed-attributes SET using the selected signature algorithm's specified input semantics.

This is deliberately different from signing:
- the original PDF bytes as one contiguous buffer;
- Majik's V1/V2 canonical payload;
- a Majik signature attestation;
- a custom JSON or CBOR representation of the document.

The algorithm provider must implement the exact algorithm semantics specified by its OID, including any pre-hash/composite rules. The PAdES orchestration layer must not manually double-hash an algorithm that expects the original message or pre-hash internally.

### 8.3 Algorithm registry

Maintain explicit cryptographic registries for:
- signature AlgorithmIdentifier OIDs and parameters;
- SubjectPublicKeyInfo algorithm OIDs;
- digest AlgorithmIdentifier OIDs;
- CMS attribute OIDs;
- PDF Filter/SubFilter values.

Maintain a separate immutable PAdES profile registry for profile identifiers and normative editions. PAdES profile descriptors are document-conformance definitions, not algorithm entries or signing presets. The separate profile/conformance design is detailed in [the profiles and utilities addendum](2026-12-28-majik-pades-profiles-and-utils-design.md).

Each cryptographic registry entry must map to the applicable provider, supported operation, required parameters, key type, digest behavior, status, and standards policy. Unknown OIDs and invalid parameters fail closed.

MajikPAdES does not maintain an independent permanent allowlist of supported signing algorithms. Candidate identifiers are derived from the public Majik Key registry and intersected with the public Majik Signature handler registry. An identifier is eligible only when Majik Key marks it as an implemented signature algorithm (stable by default; experimental only with explicit opt-in), Majik Signature provides a matching low-level handler, CMS/X.509 mappings and parameters are implemented, the certificate matches the selected key, and the applicable ETSI PAdES/TS 119 312 policy permits the exact algorithm. Reserved, unsupported, unimplemented, KEM, key-agreement, and unmapped identifiers fail closed. Conventional RSA/ECDSA or other third-party verification may be supplied by an additional vetted provider, but must be recorded separately from Majik Key-backed signing. Sign, verify, profile eligibility, and independent-validator support are distinct capabilities; a standardized OID or primitive implementation alone does not prove PAdES eligibility or validator support.

## 9. Hybrid and multi-signer strategy

### 9.1 One SignerInfo per PAdES signature

ETSI EN 319 142-1 V1.3.1 requires one SignerInfo component in each PDF Signature. Therefore, MajikPAdES cannot reproduce MJKSIG's arbitrary array of independent algorithm signatures as multiple SignerInfo entries inside one PAdES signature.

This restriction applies to one PDF signature. A PDF may contain multiple separately created signatures, such as sequential signatures from different participants. Each is added as a separate signature field/revision, with its own SignerInfo and ByteRange.

### 9.2 Standard composite signatures

A standardized composite signature is the correct path for a hybrid operation that must remain one algorithm at the CMS/PAdES layer. RFC 10073 defines Composite ML-DSA algorithm identifiers for X.509/PKIX; RFC 10082 defines their CMS use. A composite algorithm is exposed as one signature operation and uses one algorithm identifier and one signature value, while combining its specified component algorithms internally.

The defined combinations include ML-DSA-65 + Ed25519 (id-MLDSA65-Ed25519-SHA512). The current Majik Signature default combination Ed25519 + ML-DSA-87 is not one of the combinations defined by those RFCs. ML-DSA-87 combinations include Ed448 and selected RSA/ECDSA profiles, not Ed25519.

Composite ML-DSA key generation must create fresh component keys. RFC 10073 forbids reusing component key material across composite and standalone keys or across multiple composite keys. Existing standalone Majik Key Ed25519 and ML-DSA key slots must not be combined or relabelled as a standards-compliant composite key.

Consequently:
1. Single-algorithm PAdES signing can use a currently supported standalone Majik algorithm and a matching standards-compliant certificate.
2. Composite PAdES signing is enabled only after Majik Key adds dedicated composite key lifecycle support and Majik Signature exposes a corresponding composite handler using the RFC-defined combiner and identifiers.
3. MajikPAdES consumes that composite handler; it does not implement a private composite cryptographic algorithm.
4. The interoperable composite algorithm must satisfy the applicable ETSI TS 119 312 cryptographic-suite and PAdES profile constraints, and must be tested against independent CMS/PAdES validators before its support is advertised as profile-conformant. RFC standardization alone does not guarantee that a composite algorithm is permitted by a given PAdES profile or supported by a PDF validator.
5. When a validator does not support a composite algorithm, the library reports that limitation. It must not silently emit two SignerInfo entries or downgrade to a single component.

This approach preserves the one-SignerInfo PAdES rule while allowing a genuine standardized hybrid algorithm where the full ecosystem supports it.

## 10. PDF signing pipeline

The planned signing pipeline is:

1. Validate input size, PDF structure, encryption state, requested profile, signer provider, certificate, and policy before changing the document.
2. Parse the existing PDF and identify the active revision, signature fields, certification signature, field locks, and DocMDP permissions.
3. Create a new incremental revision. Never rewrite prior signed bytes.
4. Add or select a signature field and allocate a bounded Contents placeholder.
5. Calculate the exact ByteRange so it covers the complete revision being signed except the reserved Contents region, with no other gaps or unmapped bytes.
6. Hash the bytes covered by ByteRange using the selected digest.
7. Construct CMS signed attributes, including the PAdES-required certificate-binding and message-digest attributes. Keep duplicate or conflicting values out of the PDF dictionary.
8. DER-encode the CMS signed-attributes SET exactly as required for signature calculation.
9. Ask the selected provider to sign those bytes.
10. Construct DER-encoded CMS SignedData with exactly one SignerInfo, the correct AlgorithmIdentifiers, certificate material, and the generated signature.
11. Insert the encoded CMS object into Contents, validate placeholder length and final ByteRange, and return the signed PDF.
12. For B-T, B-LT, and B-LTA, append the timestamp and validation-data revisions using the corresponding profile requirements.

If the CMS object exceeds the reserved placeholder, abandon the staged revision and repeat the reservation process with a larger bound before invoking the signer. Never truncate a signature or change signed bytes after the signer has signed them.

## 11. PDF revision and multiple signatures

The PDF backend must support incremental updates and preserve all previous revisions byte-for-byte. A later signature or DSS update must be appended as a new revision.

The library must detect:
- invalid or overlapping ByteRange values;
- unsigned bytes or gaps outside the Contents placeholder;
- changes after a signature;
- changes to signed revision bytes;
- certification signature permission violations;
- field-lock violations;
- malformed cross-reference tables, object streams, and incremental-update chains;
- encrypted PDFs and unsupported encryption modes.

The implementation must be conservative when PDF parsing is ambiguous. It must not repair a malformed signed document and then claim the repaired content was covered by the original signature.

## 12. CMS and PAdES profile implementation

CMS is an internal module of MajikPAdES, not a separate project in this repository. The planned CMS layer handles ContentInfo, SignedData, SignerInfo, certificate sets, signed/unsigned attributes, AlgorithmIdentifier values, strict DER encoding, and validation.

The PAdES layer selects and enforces the baseline profile. Profile requirements are implemented as declarative, testable rules rather than scattered conditional checks.

B-B is the first implementation milestone. B-T adds a validated RFC 3161 signature timestamp. B-LT adds certificate and revocation evidence to the PDF Document Security Store (DSS) and relevant VRI structures as required by the current standard. B-LTA adds archive document timestamps that protect the accumulated validation material.

A signature must not be reported as B-T, B-LT, or B-LTA simply because optional-looking metadata happens to be present. Each claim requires every normative requirement for that level to pass.

## 13. Verification and trust model

Verification is a pipeline with separate outputs:

1. PDF structural validity and revision parsing.
2. ByteRange coverage and document-integrity validation.
3. CMS structure and signed-attribute validation.
4. Signature algorithm and public-key cryptographic verification.
5. Certificate-to-signer-key matching.
6. Certificate path and policy validation using explicit trust inputs.
7. Revocation evidence evaluation.
8. Signature/document timestamp validation.
9. PAdES baseline profile conformance.
10. Post-signature modification and permission analysis.

The public verification report must not collapse all these results into one boolean. At minimum it reports:
- document integrity;
- cryptographic signature validity;
- algorithm support/status;
- certificate and trust-path status;
- revocation status;
- timestamp status;
- PAdES profile and edition;
- modification/permission status;
- overall status: valid, invalid, or indeterminate;
- diagnostics and evidence references.

Certificates embedded in CMS or the PDF DSS are not trust anchors by themselves. The caller supplies trust policy or an explicit trust provider. Missing network evidence, unavailable revocation services, unknown algorithms, and untrusted issuers result in explicit indeterminate or unsupported states, not success.

## 14. Proposed public API shape

The public facade should resemble Majik Signature's high-level class and versioned handler pattern. The following is an API direction, not an implemented contract:

- MajikPAdES.currentProtocolVersion
- MajikPAdES.sign(document, signer, options)
- MajikPAdES.verify(document, options)
- MajikPAdES.addDocumentTimestamp(document, options)
- MajikPAdESV1 as the version-specific implementation.

The signer input contains a certificate and a SignatureProvider. Options select a PAdES baseline profile, digest/signature policy, field metadata, timestamp provider, and document permission policy. Verification options contain explicit trust and algorithm policies.

Signing returns the updated PDF plus structured operation metadata. Verification returns one structured report per recognized PDF signature. The API must not expose raw private-key material as a required caller workflow.

## 15. Exact target repository structure

The following is the planned source and test structure. The initial documentation PR creates only documentation and repository guidance; source directories and implementation files are created by the later implementation tasks. Each source file has one responsibility.

    .
    ├── .github/
    │   └── pull_request_template.md
    ├── docs/
    │   ├── architecture/
    │   │   ├── interoperability-matrix.md
    │   │   ├── cryptographic-integration.md
    │   │   ├── hybrid-signatures.md
    │   │   ├── pdf-signing-and-revisions.md
    │   │   └── verification-and-trust.md
    │   ├── standards/
    │   │   └── references.md
    │   └── superpowers/
    │       ├── specs/
    │       │   └── 2026-12-28-majik-pades-design.md
    │       └── plans/
    │           └── 2026-12-28-majik-pades-implementation.md
    ├── src/
    │   ├── index.ts
    │   ├── majik-pades.ts
    │   ├── protocol/
    │   │   ├── protocol-handler.ts
    │   │   ├── protocol-registry.ts
    │   │   └── v1/
    │   │       ├── index.ts
    │   │       ├── handler.ts
    │   │       ├── signer.ts
    │   │       ├── verifier.ts
    │   │       ├── profile.ts
    │   │       ├── types.ts
    │   │       └── constants.ts
    │   ├── core/
    │   │   ├── constants.ts
    │   │   ├── errors.ts
    │   │   ├── asn1/
    │   │   │   ├── codec.ts
    │   │   │   ├── der-encoder.ts
    │   │   │   ├── der-decoder.ts
    │   │   │   ├── ber-decoder.ts
    │   │   │   ├── oid.ts
    │   │   │   └── limits.ts
    │   │   ├── cms/
    │   │   │   ├── content-info.ts
    │   │   │   ├── signed-data.ts
    │   │   │   ├── signer-info.ts
    │   │   │   ├── algorithm-identifier.ts
    │   │   │   ├── signed-attributes.ts
    │   │   │   ├── unsigned-attributes.ts
    │   │   │   ├── validator.ts
    │   │   │   └── attributes/
    │   │   │       ├── content-type.ts
    │   │   │       ├── message-digest.ts
    │   │   │       ├── signing-certificate-v2.ts
    │   │   │       ├── signing-time.ts
    │   │   │       ├── commitment-type.ts
    │   │   │       └── signature-time-stamp.ts
    │   │   ├── crypto/
    │   │   │   ├── algorithm-identifiers.ts
    │   │   │   ├── algorithm-registry.ts
    │   │   │   ├── digest-registry.ts
    │   │   │   ├── signer-provider.ts
    │   │   │   └── provider-registry.ts
    │   │   ├── pdf/
    │   │   │   ├── document-reader.ts
    │   │   │   ├── document-writer.ts
    │   │   │   ├── incremental-writer.ts
    │   │   │   ├── byte-range.ts
    │   │   │   ├── signature-dictionary.ts
    │   │   │   ├── signature-field.ts
    │   │   │   ├── placeholder.ts
    │   │   │   ├── revision.ts
    │   │   │   ├── permissions.ts
    │   │   │   └── parser-limits.ts
    │   │   ├── pades/
    │   │   │   ├── profiles.ts
    │   │   │   ├── profile-registry.ts
    │   │   │   ├── baseline-requirements.ts
    │   │   │   └── attribute-builder.ts
    │   │   ├── certificate/
    │   │   │   ├── certificate-info.ts
    │   │   │   ├── certificate-matcher.ts
    │   │   │   ├── trust-policy.ts
    │   │   │   ├── chain-validation.ts
    │   │   │   └── revocation.ts
    │   │   ├── timestamp/
    │   │   │   ├── rfc3161-client.ts
    │   │   │   ├── token-parser.ts
    │   │   │   └── token-validator.ts
    │   │   ├── dss/
    │   │   │   ├── document-security-store.ts
    │   │   │   ├── vri.ts
    │   │   │   ├── validation-data.ts
    │   │   │   └── archive-timestamp.ts
    │   │   ├── validation/
    │   │   │   ├── verifier.ts
    │   │   │   ├── verification-result.ts
    │   │   │   ├── integrity.ts
    │   │   │   ├── algorithm-policy.ts
    │   │   │   ├── modification-analysis.ts
    │   │   │   └── report.ts
    │   │   ├── streaming/
    │   │   │   ├── source.ts
    │   │   │   ├── hash.ts
    │   │   │   └── limits.ts
    │   │   └── security/
    │   │       ├── input.ts
    │   │       ├── bounds.ts
    │   │       └── zeroize.ts
    │   ├── adapters/
    │   │   ├── majik-signature/
    │   │   │   ├── index.ts
    │   │   │   ├── signer-provider.ts
    │   │   │   └── algorithm-map.ts
    │   │   ├── majik-key/
    │   │   │   ├── index.ts
    │   │   │   └── key-provider.ts
    │   │   ├── x509/
    │   │   │   ├── index.ts
    │   │   │   └── certificate-provider.ts
    │   │   ├── tsa/
    │   │   │   ├── index.ts
    │   │   │   └── http-tsa-client.ts
    │   │   └── pdf-backend/
    │   │       ├── index.ts
    │   │       └── backend.ts
    │   ├── cli/
    │   │   ├── index.ts
    │   │   └── commands/
    │   │       ├── sign.ts
    │   │       ├── verify.ts
    │   │       └── inspect.ts
    │   └── utils/
    │       ├── bytes.ts
    │       ├── base64.ts
    │       └── stream.ts
    ├── test/
    │   ├── unit/
    │   │   ├── asn1/
    │   │   ├── cms/
    │   │   ├── crypto/
    │   │   ├── pdf/
    │   │   ├── pades/
    │   │   └── validation/
    │   ├── integration/
    │   │   ├── majik-signature/
    │   │   ├── majik-key/
    │   │   ├── signing/
    │   │   └── verification/
    │   ├── conformance/
    │   │   ├── pades-b-b/
    │   │   ├── pades-b-t/
    │   │   ├── pades-b-lt/
    │   │   ├── pades-b-lta/
    │   │   └── validators/
    │   ├── security/
    │   │   ├── pdf-parsing/
    │   │   ├── asn1/
    │   │   ├── byte-range/
    │   │   └── key-handling/
    │   ├── vectors/
    │   │   ├── cms/
    │   │   ├── algorithms/
    │   │   └── composite/
    │   └── fixtures/
    │       ├── pdf/
    │       ├── certificates/
    │       └── timestamps/
    ├── scripts/
    │   ├── security-lint.mjs
    │   └── package-smoke.mjs
    ├── .gitignore
    ├── package.json
    ├── package-lock.json
    ├── tsconfig.json
    ├── vitest.config.ts
    ├── AGENTS.md
    ├── README.md
    ├── MASTERPLAN.md
    ├── ROADMAP.md
    └── CHECKLIST.md

Directories and source files are introduced only when their implementation milestone begins. The tree is the intended architecture, not a claim that these modules already exist. The concrete PDF backend and ASN.1 codec are selected after a dependency spike; their interfaces remain stable at the boundary.

## 16. Test and conformance strategy

Testing is layered:

- Unit tests for DER/BER parsing limits, OID resolution, algorithm mapping, CMS attributes, ByteRange calculation, profile rules, and validation status.
- Integration tests using Majik Key and public Majik Signature handlers.
- End-to-end signing and verification tests for every supported PAdES level.
- Negative tests for malformed PDF objects, overlapping or incomplete ByteRanges, truncated CMS, duplicate/missing attributes, unexpected SignerInfo counts, unknown OIDs, invalid certificates, oversized objects, and placeholder overflow.
- Regression tests proving all earlier signed bytes remain unchanged after a new incremental revision.
- Independent interoperability tests against named third-party validators and their exact versions.
- Composite test vectors proving key separation, algorithm identifiers, pre-hash behavior, component verification, and rejection of unsupported combinations.

Self-verification is necessary but not sufficient. A signature created and verified only by the same implementation does not establish standards interoperability.

## 17. Implementation gates and acceptance criteria

The first implementation plan is written only after this design is approved. Each milestone must have its own tests and review gate.

The project is ready for its first implementation release only when:
- B-B PDFs contain a standards-compliant signature dictionary and DER CMS SignedData.
- Each PAdES PDF signature has exactly one SignerInfo and the exact ByteRange coverage required by the selected ETSI edition.
- CMS signed attributes and signature input match the relevant standards byte-for-byte.
- Incremental signing preserves earlier signed revisions.
- The signature verifies with at least one independent PAdES validator in addition to Majik's own verifier.
- Verification reports distinguish cryptographic integrity from certificate trust and profile conformance.
- Every claimed algorithm is recorded in the interoperability matrix with sign/verify support and external test evidence.

## Cross-platform interoperability requirement

MajikPAdES must interoperate with major PDF signing and validation applications, not merely pass internal round trips. The initial end-user targets are Adobe Acrobat/Reader desktop and LibreOffice; the European Commission DSS is the independent ETSI-oriented reference validator. See [the platform interoperability strategy](../../architecture/platform-interoperability.md).

For every advertised profile and eligible Majik Key-backed algorithm, test both directions: Majik-generated PDFs in the target application, and target-generated PDFs in MajikPAdES. Record product edition, exact version/build, OS, PDF version, SubFilter, CMS/X.509 algorithm OID/parameters, PAdES level, trust policy, direction, and result. Test sequential signatures, incremental saves, timestamp/DSS evidence, and post-signature modification handling.

Container/SubFilter support does not prove that an application supports every cryptographic algorithm. Algorithm and profile support must be independently established. Never add an algorithm outside the Majik Key capability policy to improve compatibility. If no eligible Majik Key-backed algorithm is accepted by an application, record the precise limitation and do not make a broad compatibility claim. Release claims must be limited to exact tested product/version/OS/profile/algorithm combinations.

## 18. Builder decisions intentionally left open

These are implementation choices that do not change the approved architecture:
- Select the PDF parser/writer after a spike demonstrating true incremental updates and preservation of existing signatures.
- Select the ASN.1 implementation after a spike demonstrating strict DER encoding, bounded BER parsing, OID extensibility, test-vector compatibility, and required Node/browser runtime behavior.
- Select the baseline external validator set and automate what can be automated.
- Determine whether common RSA/ECDSA verification should be provided by WebCrypto or a separate vetted provider.
- Pin compatible package versions and release tooling when package scaffolding is introduced.

The architecture is approved. Implementation is still gated on review and approval of the Stage 1 implementation plan; no implementation is authorized by this specification alone.
