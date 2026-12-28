# MajikPAdES Interoperability Matrix

This is the authoritative record of source implementation and independently tested interoperability. Source implementation is not independent conformance evidence; validator rows remain **Not tested** until exact product/build results are recorded.

## Profile support

| Capability | Target standard | Planned stage | Implementation status | Independent validator evidence |
|---|---|---:|---|---|
| PAdES B-B signing | ETSI EN 319 142-1 V1.3.1 | 3 | Source implemented in PR #7; runtime validation pending | None |
| PAdES B-B verification | ETSI EN 319 142-1 V1.3.1 | 3 | Source implemented in PR #7; runtime validation pending | None |
| PAdES B-T | ETSI EN 319 142-1 V1.3.1 / RFC 3161 | 4 | Source merged in PR #8; runtime/live-TSA validation pending | None |
| PAdES B-LT | ETSI EN 319 142-1 V1.3.1 | 5 | Source implemented in PR #9; runtime, real-PKI/PDF, and independent validation pending | None |
| PAdES B-LTA | ETSI EN 319 142-1 V1.3.1 | 6 | Source implementation merged in PR #10: /DocTimeStamp, ByteRange imprint validation, DSS evidence preservation, archival verification and renewal; runtime pending | None |
| Ed25519 + ML-DSA-65 hybrid workflow | ISO 32000 / ETSI EN 319 142-1 V1.3.1 | 7 | Source implemented on the PAdES-only branch as two serial signatures in separate incremental revisions; runtime and independent validator evidence pending | None |
| CMS/DER validation | RFC 5652 / ETSI EN 319 122-1 | 2+ | Source foundation in PR #6; execution and independent-vector gates pending | None |
| RFC 10073 composite ML-DSA-65 + ECDSA P-256 | RFC 10073 / RFC 10082; ETSI TS 119 312 V2.2.1 Table 3.3 | 7 | OID/parameter mapping is PAdES-profile-permitted; end-to-end creation is unavailable with the currently pinned Majik Key/Signature releases; external validation pending | None |
| RFC 10073 composite ML-DSA-44 + Ed25519 | RFC 10073 / RFC 10082 | 7 | OID `.39` recognized for parsing only; not enabled for PAdES signing | None |
| RFC 10073 composite ML-DSA-65 + Ed25519 | RFC 10073 / RFC 10082 | 7 | OID `.48` recognized for parsing only; not enabled for PAdES signing | None |

B-LTA source coverage now includes separate document timestamps, ByteRange imprint validation, and DSS-preserving renewal. It remains unverified against actual PDF 1.7/PDF 2.0 fixtures and independent validators; do not infer Adobe, LibreOffice, or DSS interoperability from source implementation.

## Algorithm support

The rows below are intended targets, not claims of current support.

| Algorithm/profile | Certificate and CMS standard | Planned operation | Key requirement | Status |
|---|---|---|---|---|
| Ed25519 | RFC 8410 / RFC 8419 | Sign and verify through Majik Signature | Standalone Ed25519 key and matching certificate | Source path implemented in PR #7; CMS signedAttrs uses SHA-512 per RFC 8419; real Majik credential and validator evidence pending |
| ML-DSA-44 | RFC 9881 / RFC 9882 | Sign and verify through Majik Signature | Standalone ML-DSA-44 key and matching certificate | Not implemented |
| ML-DSA-65 | RFC 9881 / RFC 9882 | Hybrid PAdES B-B/B-T component; standalone baseline signing remains blocked | `KeyId.ML_DSA_65` in the same Majik Key account as `KeyId.ED25519`, plus matching certificate | Source path implemented on PAdES-only branch; CMS uses SHA-512 per RFC 9882; integration/runtime/validator evidence pending |
| ML-DSA-87 | RFC 9881 / RFC 9882 | Sign and verify through Majik Signature | Standalone ML-DSA-87 key and matching certificate | Not implemented |
| Composite ML-DSA-65 + ECDSA P-256 | RFC 10073 / RFC 10082 | One algorithm-level composite operation and one CMS SignerInfo | Dedicated ML-DSA-65 + ECDSA P-256 composite keypair and matching composite certificate | PAdES mapping permits B-B/B-T/B-LT/B-LTA; signing remains unavailable until Majik Key and Majik Signature expose the matching composite key/handler; external tests pending |
| Composite ML-DSA-44 + Ed25519 | RFC 10073 / RFC 10082 | General-purpose composite, performance/bandwidth-sensitive use | Dedicated fresh ML-DSA-44 + Ed25519 composite keypair | OID `.39` recognized; no PAdES signing eligibility |
| Composite ML-DSA-65 + Ed25519 | RFC 10073 / RFC 10082 | General-purpose composite, not PAdES signing | Dedicated fresh ML-DSA-65 + Ed25519 composite keypair | Recognized by OID only; no PAdES signing eligibility |
| RSA / ECDSA | Applicable PKIX/CMS algorithms | Primarily third-party PDF verification through an additional provider | Certificate public key and compatible verifier provider | Not implemented |
| SLH-DSA | Applicable PKIX/CMS algorithm identifiers and profile policy | Add only after exact profile/validator requirements are confirmed | Matching standalone key and certificate | Not implemented |

## Hybrid signing workflow

The `PADES_ED25519_MLDSA65` profile is an orchestration profile over two existing standalone Majik Key identifiers, not an RFC 10073 composite algorithm. One unlocked Majik Key account must contain both keys, and two matching X.509 certificates are required.

The workflow signs the evolving PDF twice: first with Ed25519 and then with ML-DSA-65, each in a separate incremental revision and a distinct PDF signature field. Each ordinary PAdES signature contains exactly one CMS SignerInfo. The later signature's ByteRange covers the document revision including the earlier signature, as required by the PAdES-specific protocol-level hybrid approach in ETSI TS 119 312 V2.2.1 clause 6.4.1, Note 1. Verification succeeds only when both required fields use their exact standalone signature OIDs and both component reports are valid.

ML-DSA-65 CMS signed attributes use SHA-512; its AlgorithmIdentifier parameters are absent. RFC 9882 requires SHA-512 support and does not list SHA-256 as a valid digest choice for ML-DSA-65. The default PAdES baseline service continues to deny standalone ML-DSA-65 signing; only the internal hybrid workflow enables it for B-B/B-T.

RFC 10073 composite OIDs .39, .45 and .48 remain separate from the standalone-key hybrid workflow. The .45 ML-DSA-65 + ECDSA P-256 mapping retains PAdES profile eligibility, matching ETSI TS 119 312 V2.2.1 Table 3.3; its end-to-end signer remains unavailable until the required dedicated Majik Key composite key and Majik Signature handler are released. The .39 and .48 Ed25519 composites remain recognition-only and are not enabled as algorithm-level PAdES signers. This does not prohibit the standalone Ed25519 + ML-DSA-65 *protocol-level hybrid* in this document: ETSI TS 119 312 V2.2.1 clause 6.4.1 explicitly permits two PDF signatures in separate fields, with the later signature's ByteRange covering the earlier signature.

## Validator evidence template

Add one row per exact validator version and test environment. Do not write only “Adobe-compatible” or “works in PDF readers”.

| Validator and version | OS/runtime | PDF version | PAdES profile | Signature algorithm OID | Test direction | Result | Notes / evidence |
|---|---|---|---|---|---|---|---|
| Not yet tested | — | — | — | — | Majik-generated PDF | — | — |
| Not yet tested | — | — | — | — | Third-party PDF verified by Majik | — | — |

## Result vocabulary

- **Pass:** The validator accepted the claimed signature/profile and the test case passed.
- **Partial:** Cryptographic signature accepted but a profile/evidence/trust element was unsupported or incomplete.
- **Fail:** Signature, ByteRange, CMS, or profile was rejected.
- **Unsupported:** Validator does not implement the algorithm/profile.
- **Not tested:** No independent evidence yet.

A Majik-only sign/verify round trip is recorded separately from independent validator evidence.


## Majik capability source and eligibility gates

MajikPAdES does not maintain its own permanent signing-algorithm catalogue. The capability resolver derives candidates from the public Majik Key `KeyId` / `KEY_ALGORITHMS` registry and intersects them with the public Majik Signature handler registry. It then applies these per-operation gates:

1. Majik Key entry exists, has purpose `signature`, is implemented, and is `stable` or explicitly opted-in `experimental`.
2. Majik Signature provides a matching registered low-level handler with consistent standard/status metadata.
3. A standards-defined CMS AlgorithmIdentifier, parameters, X.509 SubjectPublicKeyInfo/certificate mapping, and signature semantics are implemented.
4. The certificate public key matches the Majik Key signing key.
5. The exact algorithm/parameters/digest are permitted by the applicable ETSI TS 119 312 and PAdES requirements.

The Majik Key namespace includes identifiers that may be reserved or unsupported. Presence in `KeyId` is not proof of usability. Experimental status is not standards approval. KEM and key-agreement entries are never signature algorithms. No fallback is permitted.

Algorithm support should be recorded by operation and evidence state, not one broad boolean. Distinguish Majik-backed sign, Majik-backed verify, third-party public-key verify, standards mapping implemented, ETSI eligibility, and named independent-validator result. Update the algorithm rows above only when those facts are evidenced.


## Platform interoperability matrix

The detailed method is in [platform-interoperability.md](platform-interoperability.md). Initial targets are Adobe Acrobat/Reader desktop, LibreOffice 26.2+, and the European Commission DSS 6.5.1 reference validator. DSS 6.5.1 currently documents PAdES Part 1 V1.2.1 (2024-01), so it is an additional interoperability oracle, not sole evidence for our target V1.3.1 (2026-11). A separate validator or conformance suite must cover the exact target edition. Documented support establishes why products are test targets, not proof of compatibility for any particular Majik algorithm or profile.

| Platform | Version/build | OS | Direction | PDF version | Profile | Algorithm OID/parameters | Result | Evidence |
|---|---|---|---|---|---|---|---|---|
| Adobe Acrobat / Reader | Not tested | — | Majik → platform | — | — | — | Not tested | — |
| Adobe Acrobat / Reader | Not tested | — | Platform → Majik | — | — | — | Not tested | — |
| LibreOffice | 26.2 documentation target; runtime not tested | — | Majik → platform | — | — | — | Not tested | — |
| LibreOffice | 26.2 documentation target; runtime not tested | — | Platform → Majik | — | — | — | Not tested | — |
| European Commission DSS | 6.5.1 docs; runtime not tested | — | Majik → DSS | — | — | — | Not tested | Docs cite PAdES Part 1 V1.2.1 |
| European Commission DSS | 6.5.1 docs; runtime not tested | — | DSS → Majik | — | — | — | Not tested | Docs cite PAdES Part 1 V1.2.1 |

## Required interpretation

- **Container format support** (PDF signature dictionary, ByteRange, CMS, SubFilter) is separate from **algorithm support** (OID, parameters, digest, certificate key type).
- **Profile support** is separate from both. An application that validates B-B is not presumed to support B-T, B-LT, or B-LTA.
- **Creation** and **validation** are separate directions and must be tested independently.
- **Trust display** is policy-dependent and must be reported separately from cryptographic integrity and ETSI profile conformance.
- Mark compatibility only for the exact tested version, OS, profile, algorithm, and workflow. Do not extrapolate to all versions or algorithm combinations.
- Do not treat DSS 6.5.1's documented PAdES Part 1 V1.2.1 reference as evidence of conformance to the target V1.3.1 edition.
