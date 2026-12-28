# MajikPAdES Interoperability Matrix

This is the authoritative record of source implementation and independently tested interoperability. Source implementation is not independent conformance evidence; validator rows remain **Not tested** until exact product/build results are recorded.

## Profile support

| Capability | Target standard | Planned stage | Implementation status | Independent validator evidence |
|---|---|---:|---|---|
| PAdES B-B signing | ETSI EN 319 142-1 V1.3.1 | 3 | Source implemented in PR #7; runtime validation pending | None |
| PAdES B-B verification | ETSI EN 319 142-1 V1.3.1 | 3 | Source implemented in PR #7; runtime validation pending | None |
| PAdES B-T | ETSI EN 319 142-1 V1.3.1 / RFC 3161 | 4 | Source merged in PR #8; runtime/live-TSA validation pending | None |
| PAdES B-LT | ETSI EN 319 142-1 V1.3.1 | 5 | Source implemented in PR #9; runtime, real-PKI/PDF, and independent validation pending | None |
| PAdES B-LTA | ETSI EN 319 142-1 V1.3.1 | 6 | Source implementation submitted for review: /DocTimeStamp, ByteRange imprint validation, DSS evidence preservation, archival verification and renewal; runtime pending | None |
| Sequential signatures | ISO 32000 / ETSI EN 319 142-1 | 3+ | Not implemented | None |
| CMS/DER validation | RFC 5652 / ETSI EN 319 122-1 | 2+ | Source foundation in PR #6; execution and independent-vector gates pending | None |
| Composite ML-DSA | RFC 10073 / RFC 10082 | 7 | Blocked by Majik Key/Signature support | None |

B-LTA source coverage now includes separate document timestamps, ByteRange imprint validation, and DSS-preserving renewal. It remains unverified against actual PDF 1.7/PDF 2.0 fixtures and independent validators; do not infer Adobe, LibreOffice, or DSS interoperability from source implementation.

## Algorithm support

The rows below are intended targets, not claims of current support.

| Algorithm/profile | Certificate and CMS standard | Planned operation | Key requirement | Status |
|---|---|---|---|---|
| Ed25519 | RFC 8410 / RFC 8419 | Sign and verify through Majik Signature | Standalone Ed25519 key and matching certificate | Source path implemented in PR #7; CMS signedAttrs uses SHA-512 per RFC 8419; real Majik credential and validator evidence pending |
| ML-DSA-44 | RFC 9881 / RFC 9882 | Sign and verify through Majik Signature | Standalone ML-DSA-44 key and matching certificate | Not implemented |
| ML-DSA-65 | RFC 9881 / RFC 9882 | Sign and verify through Majik Signature | Standalone ML-DSA-65 key and matching certificate | Not implemented |
| ML-DSA-87 | RFC 9881 / RFC 9882 | Sign and verify through Majik Signature | Standalone ML-DSA-87 key and matching certificate | Not implemented |
| Composite ML-DSA-65 + Ed25519 | RFC 10073 / RFC 10082 | One composite operation and one CMS SignerInfo | Dedicated fresh composite keypair; never reuse standalone components | Not implemented; cross-repo prerequisite |
| RSA / ECDSA | Applicable PKIX/CMS algorithms | Primarily third-party PDF verification through an additional provider | Certificate public key and compatible verifier provider | Not implemented |
| SLH-DSA | Applicable PKIX/CMS algorithm identifiers and profile policy | Add only after exact profile/validator requirements are confirmed | Matching standalone key and certificate | Not implemented |

## Composite algorithm constraints

The standardized composite profile id-MLDSA65-Ed25519-SHA512 is defined by RFC 10073 and RFC 10082. Its algorithm identifier is 1.3.6.1.5.5.7.6.48. This does not by itself establish PAdES profile eligibility: the applicable ETSI TS 119 312 cryptographic suite, PAdES edition, and PDF validator implementation must all be checked and recorded.

The standardized ML-DSA-87 profiles include Ed448 and specified RSA/ECDSA combinations. The current Majik Signature default pair Ed25519 + ML-DSA-87 is not a defined Composite ML-DSA profile and must not be represented using the ML-DSA-65 + Ed25519 identifier.

Composite key generation must follow RFC 10073's component-key separation requirements. This capability cannot be enabled by combining the current standalone Majik Key Ed25519 and ML-DSA-87 slots.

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
