# Phase 7 Implementation Plan — Composite hybrid signatures

## Goal

Add standards-defined, algorithm-level Composite ML-DSA support to the PAdES pipeline without inventing private CMS/X.509 encodings, splitting the hybrid into multiple signers, reusing standalone key material, or weakening algorithm policy.

## Standards decision

The PAdES-recommended Phase 7 composite is RFC 10073 id-MLDSA65-ECDSA-P256-SHA512 (OID 1.3.6.1.5.5.7.6.45). ETSI TS 119 312 V2.2.1 Table 3.3 recommends ML-DSA-65 with ECDSA P-256/P-384 for CAdES/XAdES/PAdES.

RFC 10073 id-MLDSA44-Ed25519-SHA512 (OID 1.3.6.1.5.5.7.6.39) and id-MLDSA65-Ed25519-SHA512 (OID 1.3.6.1.5.5.7.6.48) are separate general-purpose hybrids. RFC 10073 Section 10.4 recommends ML-DSA-44 + Ed25519 for performance- and bandwidth-sensitive applications. Both may be exposed by Majik Key and Majik Signature and recognized by the CMS/X.509 mapping, but neither is permitted as a PAdES signing algorithm by this implementation.

The existing Majik Signature default pair (Ed25519 + ML-DSA-87) remains two separate signatures/keys in the native multi-algorithm API. It is not a standardized composite and must not be re-encoded under either RFC 10073 OID.

## Wire requirements

### RFC 10073 P-256 composite

- Composite public value: ML-DSA-65 public key followed by uncompressed SEC 1 P-256 point.
- Composite signature: ML-DSA-65 signature followed by DER Ecdsa-Sig-Value.
- Dedicated component key material; no component key reuse with a standalone key or another composite.
- The internal protected key-store representation may be implementation-specific, but external interoperable encodings must follow RFC 10073's prescribed component representation.
- The P-256 component uses ECDSA with SHA-256; this does not change the CMS composite digest identifier.

### RFC 10082 CMS

- One CMS SignerInfo per PDF signature.
- One composite signature AlgorithmIdentifier for PAdES signing: OID 1.3.6.1.5.5.7.6.45.
- General-purpose CMS/X.509 recognition only: OID 1.3.6.1.5.5.7.6.39 and OID 1.3.6.1.5.5.7.6.48; they remain outside the permitted PAdES signing profile list.
- AlgorithmIdentifier parameters absent.
- SignedData.digestAlgorithms contains SHA-512.
- SignerInfo.digestAlgorithm is the same SHA-512 identifier.
- Signature OCTET STRING contains the single concatenated composite signature value.
- The X.509 SubjectPublicKeyInfo uses the matching composite identifier and composite public-key value.

## Implementation layers

1. **Majik Key:** add dedicated composite key identifiers, fresh component derivation, protected storage, keypair validation, and tests. Companion PR: #11.
2. **Majik Signature:** add algorithm-level composite sign/verify handlers, RFC 10073 message representative and labels, strict P-256 DER encoding/decoding, and fail-closed two-component verification. Companion PR: #31.
3. **MajikPAdES:** map OIDs/parameters/digest rules; use the existing provider registry and certificate/public-key binding; emit one SignerInfo; verify the same composite provider via the ordinary CMS/PDF path.
4. **Evidence:** run all repo checks, published RFC vectors, independent CMS/X.509 parsing, and named PAdES validators.

## Security and downgrade policy

- The composite keypair is a dedicated Majik Key object; do not concatenate the current standalone Ed25519/ML-DSA slots.
- Both component operations are mandatory. If either component is invalid or unavailable, the composite fails.
- Do not add a "best effort" single-component fallback.
- A recognized OID alone does not make a key, certificate, handler, or profile eligible.
- PAdES signing requires the intersection of the Majik Key lifecycle, Majik Signature handler, exact AlgorithmIdentifier mapping, certificate SPKI, key binding, and ETSI profile permission.
- The Ed25519 composite remains ineligible for PAdES signing under the pinned ETSI suite.

## Current source status

PAdES OID/parameter mappings, ETSI eligibility, CMS one-SignerInfo coverage for the PAdES profile, generic CMS recognition coverage for the ML-DSA-44 composite, and a capability-gated end-to-end signing/verification test are authored in the Phase 7 branch. The upstream key and handler PRs remain open; MajikPAdES still pins the currently released packages. Therefore the end-to-end test has not yet been activated or executed.

## Exit criteria

Phase 7 is release-complete only when both upstream packages are merged/published, MajikPAdES consumes those versions, clean checks pass in all three repositories, published RFC vectors pass, independent CMS/X.509 tooling accepts the emitted structures, and at least one named independent PAdES validator has a documented result. Compatibility claims must name the exact validator build, platform, PDF version, profile, OID, test direction, and evidence.
