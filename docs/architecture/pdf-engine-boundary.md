# PDF Engine Boundary and Dependency Policy

**Status:** Selected integration candidate for Phase 2; runtime and security acceptance remain open.  
**Current adapter:** src/adapters/libpdf-core  
**Current required direct dependency:** @libpdf/core@0.5.4

## 1. Decision

MajikPAdES uses LibPDF as an isolated PDF parser, PDF object-model, AcroForm and incremental-writer implementation. It does not delegate the PAdES protocol, CMS construction, ASN.1 policy, algorithm selection, signing, or trust decisions to LibPDF.

The public PdfBackend contract remains independent of third-party types. The only code allowed to import or understand LibPDF-specific APIs is the adapter under src/adapters/libpdf-core/.

The direct runtime dependency is pinned to the exact 0.5.4 version while LibPDF is beta and its API is changing. The version is a selected integration, not a release approval. Upgrade only through a reviewed version change with compile, runtime, fixture and interoperability evidence. The package is installed automatically; the adapter dynamically loads it when first instantiated.

## 2. Ownership boundaries

| Responsibility | Owner |
|---|---|
| PDF syntax parsing and cross-reference resolution | LibPDF adapter |
| PDF object model and object registration | LibPDF adapter |
| AcroForm field discovery and widget creation | LibPDF adapter |
| PDF stream filters and Flate decoding | LibPDF |
| Incremental PDF serialization | LibPDF adapter |
| Preservation check for all original input bytes | MajikPAdES adapter |
| PDF signature dictionary policy, /Filter, /SubFilter, /ByteRange, and /Contents placeholder policy | MajikPAdES |
| ByteRange validation, covered-byte extraction and CMS embedding | First-party MajikPAdES core |
| ASN.1 DER/BER codec and canonical CMS encoding | First-party MajikPAdES core |
| CMS ContentInfo, SignedData, SignerInfo and PAdES structural policy | First-party MajikPAdES core |
| AlgorithmIdentifier registry and PAdES algorithm eligibility | MajikPAdES standards policy intersected with Majik Key and Majik Signature |
| Private-key custody and signature operations | Majik Key and Majik Signature |
| X.509 trust, revocation and trusted timestamps | Dedicated future certificate/trust/TSA providers |

The LibPDF built-in signer is deliberately not the authoritative signing path. Its signing API has a narrower signer model than Majik's provider architecture. MajikPAdES creates the PDF signature dictionary and CMS representation and requests cryptographic signature operations from Majik Signature through the existing provider boundary.

## 3. Dependency policy

The dependency list below is LibPDF's implementation dependency set, not a substitute for its PDF parser or incremental writer. Installing these packages directly does not provide a PDF parser, PDF object model, xref resolver, AcroForm implementation or incremental PDF writer.

| Package | Role in LibPDF | MajikPAdES decision |
|---|---|---|
| Package | LibPDF manifest range | Role in LibPDF | MajikPAdES decision |
|---|---|---|---|
| @noble/ciphers | ^2.2.0 | Cipher primitives used by PDF security/encryption features | Do not add merely to mirror LibPDF. Add only if MajikPAdES itself imports it for an explicitly owned feature. |
| @noble/hashes | ^2.2.0 | Hash, MAC and KDF primitives | Majik Signature remains the cryptographic authority. Do not create a parallel signing/hash provider by copying LibPDF's dependency graph. |
| @scure/base | ^2.2.0 | Base encoding/decoding helpers | Existing MajikPAdES byte/Base64 utilities remain the package's utility boundary. No direct dependency is required. |
| asn1js | ^3.0.10 | General ASN.1 BER/DER representation and encoding/decoding | Do not replace StrictAsn1Codec during Phase 2. Evaluate as an independent vector/oracle and possible future X.509 parsing substrate. Do not copy this version range without a separate compatibility review. |
| lru-cache | ^11.5.1 | Internal caching | Leave as a PDF-engine implementation detail. |
| pako | ^2.1.0 | Deflate compression/decompression for PDF streams | Leave stream filter handling to the PDF engine unless a first-party parser is approved. |
| pkijs | ^3.4.0 | Higher-level X.509, CMS, PKCS#12, OCSP, CRL and timestamp structures | Evaluate separately for certificate/trust/revocation/TSP workflows. Do not let it replace Majik Signature for private-key operations or silently redefine algorithm support. |

The current LibPDF package manifest also lists @cantoo/pdf-lib as a development dependency, not a runtime dependency. The removed Cantoo adapter is not reintroduced by LibPDF's runtime dependency graph.

A package is added as a direct dependency only when MajikPAdES source imports it directly and the dependency has a documented owner, security boundary, version policy and tests. Never import a transitive dependency merely because it happens to be present below another package.

PKIjs relies on Web Crypto for cryptographic operations and on ASN1js for its ASN.1 object model. If PKIjs is adopted later, its required ASN1js peer must be the same installed copy; this must be treated as an intentional package-level integration, not an incidental transitive import.

## 4. Why the current PDF engine is not replaced by its dependencies

The seven packages above implement support functions. None is the PDF syntax and revision engine. A first-party PDF engine would still need to own and test, at minimum:

- PDF header and version handling;
- classic xref tables, xref streams, hybrid references and incremental /Prev chains;
- indirect objects, object streams, dictionaries, arrays, names, strings and streams;
- stream filter decoding, including bounded Flate decompression;
- page-tree and AcroForm traversal;
- signature dictionaries, widgets and permission transforms;
- encryption dictionaries and password authentication, if supported;
- incremental serialization and byte-for-byte preservation of prior revisions.

Reimplementing those features solely to avoid a top-level dependency would move substantial PDF-specification and hostile-input risk into MajikPAdES without eliminating the underlying work. A direct dependency on pako, asn1js or pkijs does not supply this missing functionality.

## 5. Adapter signing-preparation flow

1. Enforce the configured input-byte limit before calling the parser.
2. Load with LibPDF strict parsing (lenient: false); reject a document recovered through a permissive recovery path.
3. Inspect existing signature fields, ByteRange values, Contents values, FieldMDP locks and DocMDP permissions.
4. Reject encrypted signing and unsupported certified-document mutations.
5. Ask LibPDF whether incremental save is available; reject when it reports a blocker. Never accept an automatic full rewrite for a signing operation.
6. Create a signature field/widget and a PDF signature dictionary containing fixed-size raw ByteRange and hexadecimal Contents placeholders.
7. Save incrementally, enforce maxDocumentBytes on the serialized output, and require the entire original input to remain byte-for-byte identical as the output prefix.
8. Locate the fixed placeholders within the appended revision with linear-time scans, calculate and patch the fixed-width ByteRange, and validate its exact Contents gap.
9. Let the first-party CMS core validate DER length and zero padding, then embed detached CMS DER without shifting PDF offsets.

This prepares a signing container. It does not create the SignerInfo signature value, hash the ByteRange for signing, validate a certificate chain, verify a cryptographic signature, or establish PAdES profile conformance.

## 6. Parser safety limits and residual risk

MajikPAdES enforces maxDocumentBytes before parsing and again on serialized output. It checks the PDF object-number high-water mark, page count, signature count and CMS Contents size after parsing. LibPDF is loaded in strict mode and permissive brute-force recovery is rejected.

**These controls do not constitute complete parser resource isolation.** The public LibPDF parse options used by this adapter do not expose all the limits needed to cap object-graph allocations, stream decompression expansion, aggregate decoded bytes, parser CPU time or nesting work before allocation. A document-byte cap alone does not prevent a compressed-stream expansion attack.

Therefore:

- the hostile-PDF/parser-hardening gate remains open;
- no claim is made that this adapter is safe for arbitrary untrusted PDFs under all resource-exhaustion attacks;
- tests must include oversized and highly-compressed stream fixtures, malformed xref/object streams, excessive nesting and object-count cases;
- acceptance must include measured memory/time ceilings or a stronger parser isolation strategy before release use.

## 7. When to fork or replace LibPDF

Do not fork merely to obtain a shorter dependency list. First attempt an upstream change or a narrowly scoped adapter mitigation.

Create a maintained Majik fork or a separate @majikah/pdf-core only when a demonstrated requirement cannot be met by the upstream public API, such as:

- pre-allocation object, depth or nesting budgets;
- maximum per-stream and aggregate decompressed-byte budgets;
- cancellation/time budgets for parsing;
- xref-chain or incremental-writer behavior required by PAdES that fails the pinned fixture suite;
- an API/compatibility issue that blocks a stable, testable PdfBackend.

Any fork must preserve upstream notices and licensing. The LibPDF project is MIT-licensed, while its FontBox-derived code is separately Apache-2.0 licensed; carry the corresponding notices when redistributing derived code.

## 8. Acceptance gates

Before approving LibPDF as a release-grade PDF backend:

- [ ] Verify the exact locked @libpdf/core direct dependency installs in a clean Node.js 22.12.0+ checkout.
- [ ] Pass strict TypeScript, strong-typing, unit, build and package smoke checks.
- [ ] Exercise real unsigned, signed and multiple-revision PDFs from independent producers.
- [ ] Verify the xref/trailer /Prev chain and every prior signed revision hash after append.
- [ ] Validate exact ByteRange/Contents offsets, placeholder size, xref correctness and no-offset-shift CMS embedding.
- [ ] Exercise AcroForm field and widget creation/inspection, including existing empty signature fields.
- [ ] Test DocMDP, FieldMDP, encrypted input and unsupported transformation behavior.
- [ ] Test malformed xref, object streams, compressed-stream expansion, excessive nesting and object-count attacks.
- [ ] Record memory/time measurements and explicitly accept or close the remaining parser resource risks.
- [ ] Cross-check PDF outputs with independent parsers and target signing/validation applications.

Until the gates above pass, LibPDF remains an isolated Phase 2 integration candidate, not a security certification or interoperability guarantee.
