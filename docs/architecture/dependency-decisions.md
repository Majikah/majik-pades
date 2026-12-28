# Dependency Decisions and Acceptance Gates

**Status:** Phase 2 has a first-party ASN.1/CMS implementation and a LibPDF adapter submitted in PR #6. Runtime, fixture, parser-hardening and independent-vector validation remain open. No release-grade PDF backend approval or PAdES conformance claim is made.

## 1. Principles

- Keep public MajikPAdES contracts independent of third-party PDF, ASN.1 and PKI types.
- Add direct dependencies only for packages imported directly by MajikPAdES source.
- Do not mirror a dependency tree merely because another package uses it.
- Majik Key owns key custody and the key/algorithm namespace; Majik Signature owns cryptographic signing handlers.
- MajikPAdES owns PAdES policy, CMS structure, ByteRange semantics, algorithm eligibility and trust-provider orchestration.
- A dependency score is supply-chain evidence, not a correctness, PAdES-conformance or parser-security certificate.

## 2. Current package decisions

| Package | Relationship | Decision |
|---|---|---|
| @majikah/majik-key | Required runtime dependency | Existing public SDK integration; no private-key duplication. |
| @majikah/majik-signature | Required runtime dependency | Existing public low-level cryptographic provider integration. |
| @libpdf/core | Required direct runtime dependency, exact version 0.5.4 | Isolated PDF parser/object-model/form/incremental-writer implementation behind PdfBackend. Exact pin is intentional while the library remains beta; the adapter loads it lazily on first use. |
| asn1js | Not a MajikPAdES runtime dependency in Phase 2 | Possible independent parser/vector oracle and possible future X.509 structure dependency; evaluate separately. |
| pkijs | Not a MajikPAdES runtime dependency in Phase 2 | Candidate for later X.509, CRL, OCSP and RFC 3161 data-structure workflows; must preserve Majik Signature as the signing authority. |
| @noble/ciphers, @noble/hashes, @scure/base, lru-cache, pako | Not direct MajikPAdES dependencies | Leave as LibPDF internals unless first-party source imports them for an owned capability. The ranges in LibPDF 0.5.4 are recorded in the [PDF engine boundary](pdf-engine-boundary.md). |

The package installs LibPDF automatically as a required runtime dependency. The adapter still loads the engine lazily when a LibPdfBackend is created, so importing pure ASN.1/CMS utilities does not initialize the PDF parser.

## 3. PDF backend candidates

| Candidate | Current treatment | Decision / acceptance |
|---|---|---|
| @libpdf/core | Integrated through src/adapters/libpdf-core, required direct dependency 0.5.4 | Selected Phase 2 PDF engine. Use public PDF, PdfDict, PdfArray, PdfName, PdfNumber and PdfString APIs only. Verify incremental serialization, signature fields, malformed inputs, decompression limits, licensing and compatibility with actual fixtures. |
| @cantoo/pdf-lib | Previous adapter candidate removed from PR #6 | Not selected for this integration. |
| First-party PDF engine / Majik-maintained fork | Not implemented | Revisit only if concrete parser resource-control or standards requirements cannot be met through upstream LibPDF and a narrow adapter. |

LibPDF is currently beta software, and its public API may change between minor versions. Its package manifest lists @cantoo/pdf-lib as a development dependency rather than a runtime dependency. It provides a high-level PDF API and low-level PDF object APIs; the adapter pins the candidate version and protects the rest of the package from LibPDF-specific types. See [LibPDF's package and API overview](https://www.npmjs.com/package/@libpdf/core).

## 4. PDF engine boundary

The responsibilities and security constraints are specified in [PDF Engine Boundary and Dependency Policy](pdf-engine-boundary.md).

In summary:

- LibPDF parses PDF syntax, resolves objects, handles AcroForm fields/widgets and serializes incremental revisions.
- MajikPAdES creates the signature dictionary and fixed placeholders, validates and patches ByteRange, owns CMS/ASN.1 policy, and embeds CMS DER.
- Majik Signature and Majik Key remain authoritative for signature operations and key custody.
- The built-in LibPDF signing path is not used as the authoritative signer.
- The original input must remain an exact byte prefix after incremental serialization.
- An incremental-save blocker is fatal; a full rewrite is never accepted for a signing preparation operation.

## 5. ASN.1 and CMS decision

StrictAsn1Codec is a first-party implementation behind Asn1Codec. It provides bounded DER encoding, bounded DER/BER decoding for the structures used by CMS/PAdES, canonical SET ordering and CMS-focused primitive/tag/length validation.

The first-party typed CMS model and codec own:

- ContentInfo, SignedData, SignerInfo, AlgorithmIdentifier and Attribute structures;
- detached id-data policy;
- one SignerInfo per PAdES PDF signature;
- canonical signed-attribute signature-input encoding;
- contentType, messageDigest and signingCertificateV2 attributes;
- structural PAdES checks and algorithm-parameter policy.

Do not replace these with LibPDF's built-in CMS builder. Do not add asn1js or pkijs simply because they appear in LibPDF's package dependencies.

Potential uses are separately staged:

- asn1js: independent ASN.1 parsing/encoding oracle for exact DER and malformed-input comparisons; potentially a future certificate parser.
- pkijs: potential X.509 certificate, chain, CRL, OCSP, CMS timestamp and TSP object model for future certificate/trust work. Its cryptographic operations use Web Crypto; the Majik provider architecture remains authoritative for signing and key custody.
- If PKIjs is adopted, install and test the matching asn1js peer copy as required by PKIjs. Avoid duplicate ASN.1 class identities.

## 6. PDF parser resource limits

The adapter enforces maxDocumentBytes before parsing. It uses LibPDF with lenient: false and rejects brute-force recovered documents. Object-number high-water mark and page count are checked after parsing; signature count and Contents size are checked during inspection.

The public parser options do not expose the full resource budget needed for hostile-PDF isolation. In particular, a pre-parse file-size limit does not bound decompressed stream expansion, cumulative decoded bytes, object graph allocation, nesting or parser CPU time. This remains an open security gate. Do not describe the adapter as fully hardened for arbitrary hostile PDFs.

Required additional mitigations/evidence:
1. Fixture tests for compressed-stream expansion, oversized streams, deeply nested objects, huge object-number high-water marks, malformed xref/object streams and cyclic references.
2. Memory and execution-time measurements under the documented maximum input size.
3. Evaluate an upstream resource-limit enhancement, a bounded preflight strategy or a maintained fork if risks cannot be accepted.
4. Do not release or advertise hostile-input parser safety until limits are enforced or an explicit, evidence-backed threat-model mitigation is approved.

## 7. Mandatory PDF fixture evidence

The PDF integration gate must record:
1. Exact package version, license notices, runtime support and resolved transitive graph.
2. Unsigned, previously signed and multi-revision PDFs produced by multiple independent producers.
3. Original file hash and hashes of every prior signed revision before and after an append.
4. Signature dictionary, field/widget, ByteRange and fixed Contents placeholder offsets.
5. Correct xref/trailer updates and a validated /Prev chain.
6. DocMDP/FieldMDP, encrypted inputs, forms, annotations, malformed xref and unsupported feature behavior.
7. Parser object/stream allocation, decompression and execution-time risk.
8. Independent parser/viewer and bidirectional application validation.

A candidate fails if it rewrites a prior signed revision, silently drops document structures, creates incorrect offsets, uses a full rewrite fallback, or cannot be operated within an accepted resource-risk boundary.

## 8. Mandatory ASN.1/CMS vectors

The codec gate must record:
- canonical DER vectors for ContentInfo, SignedData, SignerInfo, signed attributes, AlgorithmIdentifiers and OIDs;
- rejection of non-canonical DER, truncated/overflowing lengths, malformed tags, invalid OIDs, excessive depth/node count and oversized values;
- bounded behavior for supported BER forms, including constructed indefinite-length encodings;
- byte-for-byte comparison with an independent ASN.1/CMS implementation;
- algorithm-specific AlgorithmIdentifier parameter validation.

## 9. Current outcome and follow-up

- [x] Keep PdfBackend and Asn1Codec independent of third-party package types (PR #5).
- [x] Implement first-party bounded DER/BER codec and first-party CMS structures (PR #6; runtime and independent vectors pending).
- [x] Add an isolated LibPDF adapter as a required direct runtime dependency and replace the earlier Cantoo adapter (PR #6; fixture validation pending).
- [x] Keep ASN1js/PKIjs and LibPDF support packages out of MajikPAdES direct dependencies unless source imports them; only @libpdf/core itself is a required direct PDF-engine dependency.
- [ ] Run clean install, strong typing, typecheck, tests, build and package smoke.
- [ ] Validate LibPDF incremental output against the full PDF fixture matrix.
- [ ] Resolve or approve parser allocation/decompression risks.
- [ ] Cross-check ASN.1/CMS outputs against independent vectors and approve algorithm-parameter handling.
- [ ] Record reproducible test output, fixture hashes, measured limits and rejected alternatives.

PR #6 records source implementation progress, not proof of dependency suitability, parser security, PAdES conformance or Adobe/LibreOffice interoperability.
