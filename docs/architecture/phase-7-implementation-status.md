# Phase 7 Implementation Status — Composite hybrid signatures

**Source status:** PAdES-side RFC 10073/RFC 10082 mappings, profile eligibility, normal provider-registry integration, one-SignerInfo CMS structure, and capability-gated end-to-end B-B signing/verification coverage are authored on the Phase 7 branch.

**Release status:** Phase 7 is not release-closed. The dedicated key and signature-handler implementations are in companion pull requests and have not yet been merged/published. The current MajikPAdES package still pins the previously released Majik Key and Majik Signature versions, so the end-to-end test is skipped until the new capabilities are available. No package test, build, or external-validator pass is claimed by this status record.

**Standards baseline:** RFC 10073, RFC 10082, ETSI TS 119 312 V2.2.1 (2026-12), ETSI EN 319 142-1 V1.3.1, RFC 5652, RFC 5280, and the relevant X.509/CMS algorithm identifier rules.

## Composite algorithms and eligibility

| Composite | OID | Intended use | PAdES status in this implementation |
|---|---|---|---|
| id-MLDSA65-ECDSA-P256-SHA512 | 1.3.6.1.5.5.7.6.45 | ML-DSA-65 + ECDSA P-256 | Mapped and permitted by the baseline PAdES profile registry, subject to certificate/key binding and a matching released handler |
| id-MLDSA44-Ed25519-SHA512 | 1.3.6.1.5.5.7.6.39 | ML-DSA-44 + Ed25519 | Recognized for parsing; no PAdES signing eligibility |
| id-MLDSA65-Ed25519-SHA512 | 1.3.6.1.5.5.7.6.48 | ML-DSA-65 + Ed25519 | Recognized for parsing; no PAdES signing eligibility |

ETSI TS 119 312 V2.2.1 Table 3.3 recommends the ML-DSA-65 + ECDSA P-256/P-384 combinations for CAdES, XAdES, and PAdES. RFC 10073 Section 10.4 separately recommends ML-DSA-44 + Ed25519 for performance- and bandwidth-sensitive general-purpose applications, and ML-DSA-65 + Ed25519 for a different general-purpose security-strength use case. Neither Ed25519 composite is enabled as a PAdES signing profile here. The existing Ed25519 + ML-DSA-87 separate-key profile is not a standardized composite and must never be relabelled with either OID.

## PAdES source implementation

### Algorithm and certificate mapping

- Registers the RFC 10073 P-256 composite OID 1.3.6.1.5.5.7.6.45 for both the CMS signature AlgorithmIdentifier and the X.509 SubjectPublicKeyInfo algorithm.
- Registers the ML-DSA-44 + Ed25519 OID 1.3.6.1.5.5.7.6.39 and ML-DSA-65 + Ed25519 OID 1.3.6.1.5.5.7.6.48 for recognition only.
- Requires absent AlgorithmIdentifier parameters for all three recognized composite OIDs (.39, .45, and .48).
- Selects SHA-512 for CMS digestAlgorithms and SignerInfo.digestAlgorithm for the composite.
- Permits the P-256 composite through the same B-B/B-T/B-LT/B-LTA eligibility path used by the baseline service; leaves standalone ML-DSA and the Ed25519 composite disallowed for PAdES signing.
- Relies on the existing certificate SubjectPublicKeyInfo equality check, signature-provider AlgorithmIdentifier equality check, and public-key binding check.

### CMS/PDF structure

- Reuses the existing CMS encoder and PAdES baseline service; a composite is represented as one signature algorithm and one combined signature value, not as multiple signer records.
- Adds a CMS structure regression test asserting one SignerInfo, one SHA-512 digestAlgorithms entry equal to the SignerInfo digestAlgorithm, the .45 composite OID, absent parameters, and the combined signature value.
- Adds a separate generic CMS structure round-trip for `.39`, confirming one SignerInfo, SHA-512, and absent parameters without granting it PAdES signing eligibility.
- Adds a capability-gated end-to-end test that creates a dedicated composite key through Majik Key, signs through the Majik Signature registry, and signs/verifies a PAdES B-B document through the normal provider interface.

## Cross-repository dependencies

- [Majik Key PR #11](https://github.com/Majikah/majik-key/pull/11) adds dedicated ML-DSA-44 + Ed25519, ML-DSA-65 + Ed25519, and ML-DSA-65 + ECDSA P-256 key IDs, composite-only component derivation, keypair validation, and key lifecycle coverage. It must be reviewed, merged, and published.
- [Majik Signature PR #31](https://github.com/Majikah/majik-signature/pull/31) adds RFC 10073 sign/verify handlers for ML-DSA-44 + Ed25519, ML-DSA-65 + Ed25519, and ML-DSA-65 + ECDSA P-256, including strict DER ECDSA handling. It depends on the new Majik Key release and must be merged/published after that dependency is available.
- Update MajikPAdES package.json and lockfile to the released versions only after those releases exist. Do not pin unpublished commit artifacts or claim that the end-to-end test has run against them.

## Acceptance gates still open

- [ ] Merge and publish Majik Key PR #11; review dedicated component-key uniqueness and key-store lifecycle.
- [ ] Merge and publish Majik Signature PR #31 after its Majik Key dependency is released.
- [ ] Update MajikPAdES dependency versions and lockfile to those published releases.
- [ ] Run clean Node.js 22.12+ install, type-safety, typecheck, complete Vitest suite, build, package smoke, and aggregate check in all three repositories.
- [ ] Run published RFC 10073/RFC 10082 test vectors for each supported composite, including negative cases where either component is invalid.
- [ ] Validate the emitted X.509 SubjectPublicKeyInfo/certificate and CMS SignedData with independent ASN.1/CMS tooling.
- [ ] Validate Majik-generated and third-party PAdES PDFs with at least one independent PAdES validator and record exact version, PDF version, profile, OID, direction, result, and evidence.
- [ ] Test supported B-B/B-T/B-LT/B-LTA flows and verify that any unsupported validator fails closed without single-component downgrade.
- [ ] Confirm the composite key component material is never reused in standalone slots or another composite.

No CI workflow is added. Source implementation and authored regression tests do not establish external standards conformance or Adobe/LibreOffice/independent-validator compatibility.
