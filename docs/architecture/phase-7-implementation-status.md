# Phase 7 Implementation Status — Majik Key-backed hybrid PAdES

**Source status:** MajikPAdES-only Ed25519 + ML-DSA-65 hybrid orchestration merged in PR #12. Positive-path multi-revision integration coverage, missing-Ed25519 regression coverage, a verification-handler fix, and key-provisioning documentation merged in PR #13. The workflow uses existing standalone key identifiers and published Majik Key / Majik Signature APIs; no upstream package changes are required.

**Release status:** The positive integration path uses a real Majik Key account and the installed Majik Signature handlers, but a deterministic in-memory PDF backend—not a production PDF parser or independent reader. No package check, complete test run, build, real-PDF validation, live TSA/PKI run, RFC 9882 vector result, or independent validator result is claimed here.

## Profile definition

The public tuple is:

`SIGNATURE_PROFILE_PADES_ED25519_MLDSA65 = [KeyId.ED25519, KeyId.ML_DSA_65]`

This is a MajikPAdES orchestration profile over two independent, existing standalone algorithms. It is **not** an ETSI-defined PAdES baseline level, an RFC 10073 Composite ML-DSA algorithm, or one combined CMS signature algorithm.

Signing uses one unlocked Majik Key account containing both key slots. MajikPAdES fails closed before certificate parsing or PDF mutation if either slot is absent, either registry entry is not an implemented signature algorithm, or the account is locked. The normal Majik Key adapter continues to scope private-key access to an operation and wipe the temporary copy.

## PAdES encoding

ETSI EN 319 142-1 V1.3.1 requires one CMS `SignerInfo` in each PDF signature. The workflow therefore creates two ordinary PAdES signatures in **separate incremental PDF revisions**:

1. Ed25519 signature and its own signature field/certificate.
2. ML-DSA-65 signature and its own signature field/certificate.

The two signatures are not placed in a single CMS `SignedData` object. Each certificate must have a SubjectPublicKeyInfo for its corresponding standalone key and pass the existing certificate-to-key binding check. A single X.509 certificate cannot simultaneously represent two distinct SubjectPublicKeyInfo algorithms.

The combined result is valid only when both named component signatures verify. There is no partial-success or single-component fallback. The API supports B-B and B-T for both components; both operations must use the same baseline level and different field names.

## CMS and algorithm policy

- Ed25519 uses its standalone OID `1.3.101.112` and SHA-512 CMS signed attributes.
- ML-DSA-65 uses its standalone OID `2.16.840.1.101.3.4.3.18`, absent AlgorithmIdentifier parameters, and SHA-512 for CMS signed attributes.
- RFC 9882 requires SHA-512 support for ML-DSA CMS. SHA-256 is not in the permitted digest set for ML-DSA-65.
- ML-DSA-65 remains ineligible for ordinary standalone PAdES signing. Its B-B/B-T permission is scoped to the internal hybrid service policy.
- RFC 10073 composite OIDs remain separate from this two-key workflow. OID .45 (ML-DSA-65 + ECDSA P-256) retains PAdES B-B/B-T/B-LT/B-LTA profile eligibility under ETSI TS 119 312 V2.2.1 Table 3.3, but end-to-end signing awaits a released dedicated Majik Key composite key and Majik Signature handler. OIDs .39 and .48 remain recognition-only as algorithm-level PAdES signer identifiers.
- ETSI TS 119 312 V2.2.1 clause 6.4.1, Note 1, explicitly permits a PAdES protocol-level hybrid using two separate PDF signature fields in successive revisions, with the later signature's ByteRange covering the earlier signature. The Ed25519 + ML-DSA-65 API implements this protocol-level route.

## Implementation coverage

- Adds the exact two-key profile tuple and public `signHybrid` / `verifyHybrid` APIs.
- Adds account-presence checks to the Majik Key adapter and a preflight regression test showing a missing ML-DSA-65 slot is rejected before certificate, PDF, or private-key operations.
- Uses the existing low-level Majik Signature handlers for each standalone algorithm.
- Reuses the existing PAdES baseline implementation, CMS signed-attribute pipeline, X.509 key binding, PDF incremental updates, and verification reports.
- Each signature preserves one-SignerInfo semantics and previous signed revisions.
- Keeps the hybrid-only ML-DSA-65 profile permission internal; the public baseline service default still rejects standalone ML-DSA-65 signing.
- Does not change package dependencies, Majik Key source, or Majik Signature source.

## Acceptance gates still open

- [ ] Run `npm run check` (type-safety, typecheck, tests, and build) on Node.js 22.12+.
- [ ] Add/run full integration fixtures with an unlocked Majik Key account containing both key IDs, two valid corresponding X.509 certificates, and real incremental PDF updates.
- [ ] Confirm the first and second signatures each contain exactly one CMS SignerInfo and preserve the earlier signed revision.
- [ ] Verify both signatures through MajikPAdES and reject missing, duplicate, wrong-field, wrong-OID, tampered, or invalid component signatures.
- [ ] Exercise B-B and B-T for both components, including separate timestamp policies and TSA evidence.
- [ ] Validate CMS ML-DSA-65 digest/parameter semantics against RFC 9882 vectors and independent implementations.
- [ ] Validate generated and third-party PDFs with an independent PAdES validator and record exact version, ETSI edition, PDF version, algorithm OIDs, direction, and result.

No CI workflow is added. No Adobe Acrobat, LibreOffice, or independent-validator compatibility is claimed.
