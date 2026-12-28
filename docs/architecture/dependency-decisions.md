# PDF and ASN.1 Dependency Decisions

**Status:** No implementation dependency selected — spike execution is still required.
**Review date:** 2026-12-28
**Applies to:** Stage 1, Task 6

## Decision summary

The core abstractions are implemented: PdfBackend keeps PDF-library types out of the public core contract, and Asn1Codec defines canonical DER encoding plus bounded DER/BER decoding.

No concrete PDF or ASN.1 package is included in dependencies or devDependencies. Public documentation is enough to shortlist candidates, but it does not prove byte-preserving incremental updates, safe parser limits, or correct behavior with the SDK's exact CMS/PAdES inputs. Selection is blocked until the fixture-based spike is executed and its output recorded.

## PDF backend candidates

| Candidate | Initial evidence | Required validation before selection |
|---|---|---|
| [@cantoo/pdf-lib](https://www.npmjs.com/package/@cantoo/pdf-lib) | Documents an incremental-update mode intended for append-oriented document updates. | Verify prior revision bytes are preserved exactly; inspect xref/trailer and signature dictionaries; exercise ByteRange/Contents placeholder sizing, forms, annotations, DocMDP/FieldMDP, encryption and malformed PDFs. |
| [@libpdf/core](https://www.npmjs.com/package/@libpdf/core) | Advertises PDF editing and signature-related capabilities, including incremental update workflows. | Verify the low-level incremental writer can be adapted without adopting its signature policy; prove prior-revision preservation and bounded parsing; inspect license, dependencies and API stability. |
| [ts-pdf-edit](https://www.npmjs.com/package/ts-pdf-edit) | An append/update-oriented candidate identified during discovery. | Establish maintenance maturity, security history, supported PDF features, Node compatibility, license and signed-revision preservation. It is not selected. |

The base pdf-lib API must not be selected merely because it can read and write PDFs. The required property is a tested append-only incremental update that leaves every prior signed revision byte-for-byte unchanged.

## ASN.1 codec candidates

| Candidate | Initial evidence | Required validation before selection |
|---|---|---|
| [asn1-ts](https://www.npmjs.com/package/asn1-ts), discovery snapshot 11.5.5 | ESM-oriented ASN.1 implementation with DER/CER/BER functionality and TypeScript types. | Verify canonical DER output, non-canonical DER rejection, bounded BER parsing, OID handling, malformed/truncated lengths, indefinite-length handling, CMS vectors, runtime support, license and maintenance. |
| [asn1js](https://www.npmjs.com/package/asn1js), discovery snapshot 4.1.0 | ESM-compatible ASN.1 library with DER/BER parsing and browser/Node support. | Verify parser depth/node/value limits can be enforced before unbounded allocation, canonical DER behavior, CMS vectors, malformed-input handling, Node support, license, security history and dependencies. |

The discovery versions above are candidate snapshots, not dependency pins or compatibility claims. Re-check published versions and advisories when the spike is run.

## Mandatory PDF spike evidence

The spike must use the PdfBackend contract and a version-pinned candidate. Record:

1. Candidate version, license, runtime support, transitive dependencies, maintenance activity and security advisories.
2. Unsigned PDFs; previously signed PDFs; multiple incremental revisions; forms and annotations; DocMDP/FieldMDP; malformed xref/trailer inputs; encrypted inputs; and oversized objects.
3. Original file hash and hashes of every prior revision byte range before and after each append.
4. Signature dictionary creation, fixed Contents reservation, exact ByteRange, placeholder overflow behavior, and incremental save behavior.
5. Explicit outcomes for unsupported encryption/features and malformed inputs.
6. Browser support separately from Node support.

A candidate fails if it rewrites a prior signed revision, silently drops document structures, produces incorrect ByteRange offsets, or cannot enforce resource limits. No candidate is selected until a passing report exists.

## Mandatory ASN.1 spike evidence

The spike must use the Asn1Codec contract and record:

1. Candidate version, license, ESM/Node/browser support, dependencies, maintenance and security history.
2. Canonical DER round-trip vectors, including CMS ContentInfo, SignedData, SignerInfo, signed attributes and AlgorithmIdentifiers.
3. Rejection of non-canonical DER, truncated/overflowing lengths, invalid OIDs, malformed tags, excess nesting, excess node counts and oversized values.
4. Explicit, bounded behavior for supported BER forms, including indefinite-length encodings.
5. Deterministic output bytes and vector interoperability with an independent ASN.1 implementation.

A candidate fails if limits cannot be applied before unsafe allocation, canonical DER cannot be guaranteed, or malformed inputs can bypass error handling.

## Current outcome and follow-up

- [x] Core PDF and ASN.1 interfaces exist and contain no third-party package types.
- [x] Candidate discovery and acceptance criteria are documented.
- [ ] Run the PDF fixture spike and select a backend only if all mandatory gates pass.
- [ ] Run the ASN.1 vector spike and select a codec only if all mandatory gates pass.
- [ ] Pin selected versions and record reports, fixture hashes, limitations and rejected alternatives.

Until those unchecked items have executed test output, Stage 1 remains open. Keeping the interfaces and recording the selection blocker is safer than introducing an unproven parser or writer.
