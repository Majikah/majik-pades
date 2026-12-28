# Phase 8 Security and Release Status

**Source status:** Security-hardening controls and targeted adversarial regression tests have been authored on the consolidated Phase 8 branch.

**Release status:** Not release-ready. The maintainer's latest test run reports 4 failing tests (with 126 passing tests across the reported run). Targeted source/test corrections for those failures have now been pushed, but Vitest and the full `npm run check` have **not yet been rerun against this newest head**. Package smoke, fuzzing, real-PDF/PKI/TSA testing, RFC 9882 vectors, and independent PAdES validation remain unverified.

## First local check attempt and corrections

On 2026-12-28, the maintainer provided output from an initial `npm run check` attempt against the pre-fix Phase 8 head. It identified:

- Strong-typing violations in ASN.1 codec wrappers, provider wrappers, and array handling after runtime `Array.isArray` checks.
- Module-load failures caused by double-escaped control-character regular expressions, plus an over-escaped separator in TSA policy OID validation.
- A compatibility failure where a valid `SignatureProvider` exposed its readonly `algorithm` through a prototype getter.
- A rectangle-validation message that no longer matched the established test assertion.

The current branch includes concrete annotations and typed array snapshots; valid control-character/OID checks; one-time snapshotting of inherited readonly `SignatureProvider.algorithm` getters while continuing to reject own accessors; and the compatible rectangle error wording. **These are source corrections only: rerun `npm run check` on the current branch before treating the failures as resolved.**



## Second local check attempt and TypeScript corrections

On 2026-12-28, the maintainer reran `npm run check` after the first set of corrections. **Strong typing passed for all 95 TypeScript files.** TypeScript compilation then reported 20 errors, grouped as follows:

- Defaulted CMS collection and stream chunk limits were inferred as literal types instead of `number`.
- Array descriptor objects were annotated as `PropertyDescriptorMap`, which requires a symbol index signature not supplied by the array overload of `Object.getOwnPropertyDescriptors`.
- The timestamp backend snapshot claimed to return the full `PdfBackend` interface despite only exposing the timestamp-specific subset actually used by that service.
- The hybrid signing module used `PAdESSignOptions` without importing the type.
- The TSA accessor test fixture omitted the required `timeoutMs` property.

The current branch widens the numeric parameters, uses string-keyed `Record<string, PropertyDescriptor>` for array descriptor maps, narrows the document-timestamp backend to the methods the service consumes, imports `PAdESSignOptions`, and supplies the required timeout in the test fixture. **These are source corrections; the updated typecheck and complete `npm run check` still need to be executed.**

## Third local test attempt and behavioral corrections

On 2026-12-28, the maintainer reported a Vitest run with 4 failed tests and 126 passing tests. The failures were traced and corrected as follows:

- **PDF rectangle bounds assertion:** separated non-finite coordinate validation from the coordinate-magnitude ceiling. Malformed numeric values now report the finite-coordinate error; out-of-range values report the bounded-coordinate error.
- **Prepared PDF revision identity:** the security wrapper now retains the exact backend-issued prepared object privately, returns a detached validated snapshot to the service, checks that the backend object has not changed before embedding, and passes the original object back to the backend. The baseline service no longer makes an unnecessary second snapshot that would break identity-sensitive backends. The same identity-preserving validation is applied to document timestamp revisions.
- **B-LT verification options:** long-term validation now projects only `PAdESVerifyOptions` fields into baseline verification, excluding the LTV-only `validationMaterialProvider` field that the baseline verifier correctly rejects.
- **Empty document-timestamp verification:** the test backend now reports the actual input document byte length instead of a stale fixed length, preserving the production invariant that `inspect().byteLength` must match the input PDF.

These corrections are committed but **have not yet been rerun in Vitest or through `npm run check`**. Existing targeted tests cover the affected paths; a passing result is not claimed.

## Fourth local check attempt and follow-up correction

On 2026-12-28, the maintainer reported the next `npm run check` run: 24 of 25 test files passed, with 129 of 130 tests passing. The remaining findings were:

- **Strong-typing policy:** two conditional projections attempted to read hybrid field-name properties that are not part of `PAdESVerifyOptions`. Those unsupported reads have been removed from the B-LT baseline projection.
- **B-LT verification:** `PAdESLongTermValidationService.verify()` still spread the complete LTV trust-options object into the strict baseline verifier. That spread could forward the LTV-only `validationMaterialProvider`; the code now explicitly projects only the supported verification options and supplies the per-signature timestamp and embedded DSS intermediates.

The correction is committed to the Phase 8 branch. **It has not yet been rerun locally; neither the strong-typing result nor the affected B-LT test is claimed as passing.**

## Implemented source controls

- Package-owned hard ceilings for PDF, ASN.1, CMS, utility buffers, streams, X.509, DSS, PDF fields, and TSA transport.
- Caller-configured PDF and ASN.1 limits can be lowered but cannot exceed package maxima.
- Bounded Base64 decode, byte concatenation, stream byte totals, and stream chunk counts before final allocation.
- Strict field and plain-option snapshots that reject accessors, unknown own keys, symbol keys, and malformed/sparse arrays at selected security-sensitive boundaries.
- Copies of caller-owned PDF documents, certificates, nonces, trust material, key references, prepared PDF revisions, and provider configuration before asynchronous operations.
- Prepared-PDF backend metadata validation before ByteRange/Contents values are consumed.
- Bounded CMS collections, X.509 certificate DER and extension counts, duplicate X.509 extension OID rejection, and bounded DSS reads/writes.
- HTTPS-first HTTP TSA transport with URL credential/fragment rejection, redirect rejection, status/media-type validation, Content-Length checks, byte/chunk limits, and timeout enforcement covering fetch and streamed body reads.
- Document timestamp input snapshots, response bounds, and a service-owned timeout race for injected TSA providers.
- Frozen prototypes/constructors for library-owned parser, adapter, service, protocol, and registry classes where method replacement is not an extension point.
- Existing Majik Key operation-scoped private-key copies and temporary-buffer zeroization remain intact.

## Resource ceilings

| Boundary | Package maximum |
|---|---:|
| PDF document / utility byte input | 64 MiB |
| PDF indirect objects / pages | 100,000 / 10,000 |
| PDF signatures / document timestamps | 256 |
| PDF signature Contents | 16 MiB |
| ASN.1 input/value bytes | 16 MiB |
| ASN.1 nesting depth / nodes | 64 / 100,000 |
| General collection entries / async stream chunks | 4,096 / 65,536 |
| PDF field name / optional text | 256 / 1,024 characters |
| PDF coordinate magnitude | 10,000,000 |
| DSS entries per kind / aggregate bytes | 1,024 / 64 MiB |
| X.509 certificate / TSA request | 1 MiB / 1 MiB |
| TSA response / timeout ceiling | 16 MiB / 120,000 ms |

These are package ceilings, not recommended per-operation targets. Deployments may choose lower limits.

## Adversarial regression tests authored

The new `test/security/phase-8-adversarial.test.ts` covers:

- Base64 pre-decode size checks and canonical encoding rejection.
- Stream byte totals and chunk-count enforcement, including repeated empty chunks.
- Accessor-backed field options, unknown/symbol properties, oversized field names, excessive coordinates, and invalid page indices.
- ByteRange and prepared PDF signature metadata ceilings.
- Attempts to raise PDF backend and X.509 parser limits above package maxima.
- Signing and hybrid options with getters, asserting getters are not invoked and certificate/PDF providers are not called.
- A TSA fetcher that never resolves and a response body that stalls during reading.
- Frozen prototypes for security-sensitive library-owned classes.

These tests are authored but have **not** been executed in a local Node.js environment.

## Explicit residual risks and release blockers

1. **PDF parser allocations/decompression:** The current public LibPDF API used by this adapter exposes no pre-allocation object, decoded-stream, decompression-ratio, or parser-memory quotas. The input byte cap and post-parse object/page checks reduce exposure but do not prove protection from every decompression/allocation bomb. Obtain upstream quotas or approve a process/worker isolation strategy before making such a claim.
2. **Fuzz/property testing:** Deterministic adversarial tests are authored; a fuzz/property-based corpus for ASN.1, PDF object graphs, CMS, X.509, and RFC 3161 still needs to be executed and reviewed.
3. **Local execution:** Run `npm run type-safety`, `npm run typecheck`, `npm test`, `npm run build`, `npm run check`, and `npm run package:smoke` from a clean Node.js 22.12+ environment; fix every failure.
4. **Real documents and credentials:** Validate actual PDF 1.7/2.0 fixtures, real Majik Key accounts and X.509 certificates, incremental revisions, B-T/B-LT/B-LTA, and prior-revision byte preservation.
5. **External cryptographic evidence:** Validate ML-DSA-65 CMS semantics against RFC 9882 vectors and an independent CMS implementation; perform bidirectional testing against exact-version Adobe Acrobat/Reader, LibreOffice, and an independent validator implementing the target ETSI edition.
6. **Release administration:** Finalize dependency/security review, license, package metadata, versioning, changelog, release notes, and vulnerability-reporting instructions.

## Release decision

**Not release-ready.** The source hardening and targeted tests are authored, but there is no executed check suite, parser isolation proof, real-PDF/PKI/TSA evidence, or independent PAdES validator result. Keep the Phase 8 PR in draft until local checks pass and retain the open release gates above.