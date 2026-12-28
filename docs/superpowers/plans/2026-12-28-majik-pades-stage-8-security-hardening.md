# Phase 8 — Security Hardening and Release Closure Plan

## Objective

Deliver one consolidated MajikPAdES-only hardening change set covering parser, signing, verification, trust, timestamp, utility, and provider boundaries. Include Phase 8 release planning and adversarial tests. Do not modify Majik Key or Majik Signature, add unpublished dependencies, or add CI workflows.

## Workstreams

### 1. Resource policy

- Define package-owned hard ceilings in one canonical security policy module.
- Allow callers to narrow resource limits but never to raise package maxima.
- Bound PDF bytes/pages/objects/signatures/Contents, ByteRange offsets, ASN.1 bytes/depth/nodes, CMS collections, X.509 certificate/extension data, DSS material, PDF field metadata, utility allocations, stream chunks, and RFC 3161 requests/responses/timeouts.
- Apply both byte budgets and item/chunk-count budgets. Reject oversized input before concatenation, allocation, parser invocation, or downstream cryptographic work wherever the public API permits.

### 2. Input validation and snapshots

- Treat plain options and metadata records as untrusted data.
- Validate own properties and reject accessors, unsupported keys, symbol keys, sparse arrays, invalid types, unsafe integers, invalid dates, excessive string lengths, and non-finite coordinates.
- Snapshot documents, certificates, nonces, trust anchors, intermediates, prepared PDF revisions, and provider configuration before asynchronous use.
- Ensure invalid inputs fail before certificate parsing, private-key access, provider invocation, or PDF mutation when required by the workflow.
- Keep provider injection explicit and wrap/bind public provider methods where appropriate; do not claim this creates a sandbox.

### 3. PDF, ASN.1, CMS and X.509

- Enforce ASN.1 decoder limits and CMS collection bounds on encode/decode paths.
- Validate the metadata returned by PDF backends before consuming ByteRange offsets or Contents reservation values.
- Bound PDF field names, strings, pages, coordinate magnitude, widgets, annotations, and FieldMDP collections.
- Bound DSS entry counts, per-item DER bytes, and aggregate bytes when reading and writing.
- Bound X.509 DER input and extension count, reject duplicate extension OIDs, and convert parser failures to controlled errors.
- Preserve fail-closed algorithm identifiers, absent-parameter rules, certificate-to-key binding, explicit trust policy, and exactly one CMS SignerInfo per PDF signature.

### 4. TSA transport and timestamp services

- Require HTTPS unless a development-only explicit HTTP exception is enabled.
- Reject endpoint credentials/fragments and redirects; validate status, Content-Type, Content-Length, and streamed body.
- Enforce byte and chunk limits and a timeout across both fetch and response-body reads.
- Enforce a service-owned timeout race for injected TSA providers as well as the built-in HTTP transport.
- Keep transport status separate from RFC 3161 token signature, imprint, certificate-purpose, and trust validation.

### 5. Runtime integrity

- Freeze library-owned implementation prototypes and constructors where method replacement is not a supported extension mechanism.
- Freeze per-instance public configuration state where appropriate.
- Do not freeze objects supplied by callers or dependencies. Snapshot/bind the public methods and validate their returned values instead.
- Retain private-key operation scoping and zeroization of adapter-owned temporary copies.

### 6. Adversarial tests

- Add deterministic tests for malformed and oversized input, accessor/property injection, sparse arrays, empty-chunk streams, invalid prepared PDF metadata, raised parser limits, malformed certificates, and hung/rejecting TSA providers.
- Assert the correct ordering: invalid input must be rejected before certificate parsing, private-key access, or PDF mutation where applicable.
- Add fuzz/property-based testing for ASN.1, PDF object graphs, ByteRange, CMS, X.509, and RFC 3161 as a release evidence requirement.
- Keep external services out of deterministic unit tests; use controlled fake transports and in-memory fixtures for regression coverage.

### 7. Documentation and release gates

- Synchronize AGENTS.md, README.md, MASTERPLAN.md, ROADMAP.md, CHECKLIST.md, Phase 7/8 status, and interoperability docs.
- Record hard ceilings, threat assumptions, non-goals, and residual PDF parser allocation/decompression limitations.
- Keep Phase 8 open until local checks, package smoke, fuzzing, real PDF/PKI/TSA fixtures, published CMS vectors, bidirectional interoperability, and final package/security review have evidence.

## Package hard ceilings

| Boundary | Maximum |
|---|---:|
| PDF document / utility bytes | 64 MiB |
| PDF indirect objects / pages | 100,000 / 10,000 |
| PDF signatures / document timestamps | 256 |
| PDF Contents | 16 MiB |
| ASN.1 input / values | 16 MiB |
| ASN.1 depth / nodes | 64 / 100,000 |
| General collection entries / stream chunks | 4,096 / 65,536 |
| PDF field name / optional text | 256 / 1,024 characters |
| PDF coordinate magnitude | 10,000,000 |
| DSS entries per kind / aggregate bytes | 1,024 / 64 MiB |
| X.509 certificate / TSA request | 1 MiB / 1 MiB |
| TSA response / timeout maximum | 16 MiB / 120,000 ms |

These are maximum ceilings, not performance guarantees. A deployment can configure lower limits.

## Required local validation

Run from a clean Node.js 22.12.0+ checkout:

```powershell
npm run type-safety
npm run typecheck
npm test
npm run build
npm run check
npm run package:smoke
```

Also execute fuzz/property suites, real PDF 1.7/2.0 fixtures, real Majik Key credentials, live TSA/PKI tests, RFC 9882 vectors, and the bidirectional version-pinned interoperability matrix.

## Known limitation

The current public LibPDF API does not expose pre-allocation object, decompression-ratio, decoded-stream allocation, or parser-memory quotas. An input byte cap and post-parse object/page checks are not equivalent to memory isolation. Obtain an upstream quota API or document and approve process/worker isolation before claiming complete decompression-bomb resistance.

## Completion rule

Do not mark Phase 8 complete or publish a release until every applicable command, fuzz suite, fixture, standards vector, trust/TSA test, validator, package, and security-review item has dated evidence. Authored-but-unrun tests do not satisfy the release gate.