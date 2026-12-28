# PDF and ASN.1 Dependency Decisions

**Status:** A first-party ASN.1 codec and an optional PDF adapter are implemented in PR #6; runtime/fixture validation remains open, so no release-grade dependency selection is claimed.  
**Review date:** 2026-12-28  
**Applies to:** Stage 1 dependency gates and Stage 2 PDF/CMS foundation.

## Decision summary

The public core contracts remain independent of third-party PDF/ASN.1 types. Stage 2 adds a first-party StrictAsn1Codec and an optional Cantoo PDF adapter.

- The ASN.1 codec has no third-party runtime dependency. Its canonical DER and bounded BER behavior is subject to independent vector validation before release use.
- @cantoo/pdf-lib is declared as an optional peer dependency at ^2.11.1 and used by the new adapter. The range is an integration candidate, not a validated release pin.
- No PDF dependency is considered selected until the actual package is installed and fixture evidence proves its incremental writer, parser behavior, signature-field handling and resource-limit story.

## PDF backend candidates

| Candidate | Current treatment | Required validation before selection |
|---|---|---|
| [@cantoo/pdf-lib](https://www.npmjs.com/package/@cantoo/pdf-lib) | Optional peer integration in PR #6 at ^2.11.1. Its incremental-update load/save path is used; MajikPAdES creates the signature dictionary and ByteRange itself. The upstream API does not supply a complete specialized PAdES signer/verifier. | Install and exercise the exact package; verify prior revision bytes and xref/trailer state; validate signature field/widget handling, Contents offsets, DocMDP/FieldMDP, encryption, malformed PDFs and parser allocation limits. |
| [@libpdf/core](https://www.npmjs.com/package/@libpdf/core) | Alternative candidate; not integrated or selected. | Verify whether it offers stronger parser resource controls and whether its incremental writer can be used without delegating signature policy; inspect API stability, license, dependencies and fixture behavior. |
| [ts-pdf-edit](https://www.npmjs.com/package/ts-pdf-edit) | Earlier discovery candidate; not integrated or selected. | Establish maintenance maturity, security history, supported PDF features, Node compatibility, license and signed-revision preservation. |

The Cantoo adapter checks the input byte limit before invoking the parser. Its configured indirect-object and page-count limits are applied after parsing and therefore do not prevent parser-internal allocations. The current integration is not accepted as a hardened hostile-PDF parser until this gap is resolved or an explicit mitigation is approved.

## ASN.1 codec strategy

| Candidate | Current treatment | Required validation |
|---|---|---|
| StrictAsn1Codec | First-party implementation behind Asn1Codec; no external runtime package. Implements bounded DER encoding, bounded DER/BER decoding, canonical SET OF handling and CMS-used primitive checks. | Execute tests; cross-check output against independent DER/CMS vectors and another implementation; test malformed values, limits, indefinite BER and OID edge cases. |
| [asn1-ts](https://www.npmjs.com/package/asn1-ts), discovery snapshot 11.5.5 | Potential independent comparison/oracle; not a MajikPAdES runtime dependency. | Re-check current version, license, ESM/Node/browser support and maintenance; compare canonical bytes and malformed-input behavior. |
| [asn1js](https://www.npmjs.com/package/asn1js), discovery snapshot 4.1.0 | Potential independent comparison/oracle; not a MajikPAdES runtime dependency. | Re-check current version, license, parser resource controls, Node support, dependencies and security history before use. |

StrictAsn1Codec validates the ASN.1 forms currently needed by CMS/PAdES. It is not presented as complete semantic validation for every ASN.1 universal type. Its independent-vector and broader semantic review gates remain open.

## Mandatory PDF fixture evidence

The PDF spike must use the PdfBackend contract and a version-pinned candidate. Record:

1. Exact package version, license, runtime support, transitive dependencies, maintenance activity and security advisories.
2. Unsigned PDFs; previously signed PDFs; multiple incremental revisions; forms and annotations; DocMDP/FieldMDP; malformed xref/trailer inputs; encrypted inputs; and oversized objects/streams.
3. Original file hash and hashes of every prior revision byte range before and after each append.
4. Signature dictionary creation, fixed Contents reservation, exact ByteRange, placeholder overflow behavior, xref/trailer update and incremental save behavior.
5. Explicit outcomes for unsupported encryption/features and malformed inputs.
6. Parser memory/allocation limits and whether each limit is enforced before or after allocation.
7. Browser support separately from Node support.

A candidate fails if it rewrites a prior signed revision, silently drops document structures, produces incorrect ByteRange offsets, or cannot be operated within an acceptable resource-risk boundary.

## Mandatory ASN.1 vector evidence

The codec spike must record:

1. Exact codec implementation/version, license and runtime requirements.
2. Canonical DER vectors for CMS ContentInfo, SignedData, SignerInfo, signed attributes, AlgorithmIdentifiers and OIDs.
3. Rejection of non-canonical DER, truncated/overflowing lengths, invalid OIDs, malformed tags, excess nesting, excess node counts and oversized values.
4. Explicit, bounded behavior for supported BER forms, including indefinite-length constructed encodings.
5. Deterministic output bytes and vector interoperability with an independent ASN.1 implementation.

A codec fails if limits cannot be applied before unsafe allocation, canonical DER cannot be guaranteed for supported structures, or malformed inputs can bypass error handling.

## Current outcome and follow-up

- [x] Keep PdfBackend and Asn1Codec interfaces independent of third-party package types (PR #5).
- [x] Implement a first-party bounded DER/BER codec behind Asn1Codec (PR #6; execution pending).
- [x] Integrate an optional @cantoo/pdf-lib adapter behind PdfBackend (PR #6; runtime fixture validation pending).
- [ ] Run the pinned PDF fixture spike and select a PDF backend only if all mandatory gates pass.
- [ ] Run independent ASN.1/CMS vector checks and approve StrictAsn1Codec for release use.
- [ ] Record clean install/typecheck/test/build/package smoke results, fixture hashes, reports, limitations and rejected alternatives.
- [ ] Resolve parser-internal allocation risk or approve a mitigation based on measured evidence.

PR #6 records implementation progress, not proof of dependency suitability or PAdES conformance. Stage 1 and Stage 2 remain open until their verification and dependency gates have reproducible results.
