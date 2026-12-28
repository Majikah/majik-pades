# Standards References

This file records the normative standards baseline for MajikPAdES. A cited standard does not imply that a corresponding feature has been implemented. Recheck the official ETSI, ISO, IETF, and NIST publication status before each implementation milestone and release. Do not substitute a draft for a published normative edition.

## PAdES and PDF

- **ETSI EN 319 142-1 V1.3.1 (2026-11)** — PAdES building blocks and baseline signatures. This is the initial PAdES profile target and defines B-B, B-T, B-LT, and B-LTA.
  - https://www.etsi.org/deliver/etsi_en/319100_319199/31914201/01.03.01_60/en_31914201v010301p.pdf
- **ETSI EN 319 142-2** — Additional PAdES signature profiles. Consult the published edition before adding profiles outside Part 1 baseline.
  - https://www.etsi.org/deliver/etsi_en/319100_319199/31914202/
- **ISO 32000-1:2008** — PDF 1.7 document model and digital signatures.
  - https://www.iso.org/standard/51502.html
- **ISO 32000-2:2020** — PDF 2.0 document model and digital signatures.
  - https://www.iso.org/standard/75839.html

## CAdES, CMS, and signature attributes

- **ETSI EN 319 122-1 V1.3.1 (2023-06)** — CAdES building blocks and baseline signatures used by PAdES.
  - https://www.etsi.org/deliver/etsi_en/319100_319199/31912201/01.03.01_60/en_31912201v010301p.pdf
  - ETSI proposed a revision work item in November 2026. Until a new edition is published, V1.3.1 remains the published reference; monitor the ETSI work programme.
- **ETSI EN 319 102-1 V1.4.1 (2024-06)** — Procedures for creation and validation of AdES digital signatures.
  - https://www.etsi.org/deliver/etsi_en/319100_319199/31910201/01.04.01_60/en_31910201v010401p.pdf
  - ETSI's V1.4.7 revision was endorsed as a final draft in December 2026, with EN approval scheduled to begin in January 2027. It is not yet the published normative edition as of 2026-12-28; monitor it and do not treat the draft as a published standard.
- **RFC 5652** — Cryptographic Message Syntax (CMS), including SignedData, SignerInfo, signed attributes, and certificates.
  - https://www.rfc-editor.org/rfc/rfc5652.html
- **RFC 6211** — CMS Algorithm Identifier Protection Attribute.
  - https://www.rfc-editor.org/rfc/rfc6211.html

## Cryptographic suites and algorithms

- **ETSI TS 119 312 V2.2.1 (2026-12)** — Cryptographic Suites. This is the algorithm-policy baseline for the initial design. It includes signature algorithms, post-quantum algorithms, hybrid suites, and use-specific algorithm recommendations.
  - https://www.etsi.org/deliver/etsi_ts/119300_119399/119312/02.02.01_60/ts_119312v020201p.pdf
  - Table 3.3 identifies ECDSA P-256/P-384 + ML-DSA-65 as the recommended algorithm-level hybrid for CAdES/XAdES/PAdES, and Ed25519 + ML-DSA-65 as a general-purpose algorithm-level hybrid. Clause 6.4.1, Note 1, separately permits a PAdES protocol-level hybrid as two signatures in separate PDF signature fields, with the later signature's ByteRange covering the document including the earlier signature. The MajikPAdES Ed25519 + ML-DSA-65 workflow follows this protocol-level route; it is not encoded under the RFC 10073 composite OID.
  - Pin this edition for the initial implementation. Reassess it before release if ETSI publishes a newer edition or applicable policy changes.
- **NIST FIPS 204** — Module-Lattice-Based Digital Signature Standard (ML-DSA).
  - https://csrc.nist.gov/pubs/fips/204/final
- **NIST FIPS 205** — Stateless Hash-Based Digital Signature Standard (SLH-DSA).
  - https://csrc.nist.gov/pubs/fips/205/final

## Certificates, PKIX, and CMS algorithm identifiers

- **RFC 2986** — PKCS #10: Certification Request Syntax Specification. Defines the signed CertificationRequestInfo containing the requester's subject name and public key, plus proof of possession and optional attributes; the request is submitted to a CA for certificate issuance.
  - https://www.rfc-editor.org/rfc/rfc2986.html
- **RFC 5280** — Internet X.509 Public Key Infrastructure certificate and CRL profile.
  - https://www.rfc-editor.org/rfc/rfc5280.html
- **RFC 3279** — Algorithms and Identifiers for the Internet X.509 Public Key Infrastructure Certificate and CRL Profile.
  - https://www.rfc-editor.org/rfc/rfc3279.html
- **RFC 4055** — Additional Algorithms and Identifiers for RSA Cryptography for use in the Internet X.509 Public Key Infrastructure Certificate and CRL Profile.
  - https://www.rfc-editor.org/rfc/rfc4055.html
- **RFC 8410** — Algorithm Identifiers for Ed25519, Ed448, X25519, and X448 for use in X.509.
  - https://www.rfc-editor.org/rfc/rfc8410.html
- **RFC 8419** — Use of EdDSA in the Cryptographic Message Syntax (CMS).
  - https://www.rfc-editor.org/rfc/rfc8419.html
- **RFC 9881** — ML-DSA algorithm identifiers for X.509 certificates and CRLs.
  - https://www.rfc-editor.org/rfc/rfc9881.html
- **RFC 9882** — Use of ML-DSA in CMS.
  - https://www.rfc-editor.org/rfc/rfc9882.html
- **RFC 10073 (2026-11)** — Composite ML-DSA for X.509/PKIX.
  - https://www.rfc-editor.org/rfc/rfc10073.html
  - Defines id-MLDSA44-Ed25519-SHA512 (OID 1.3.6.1.5.5.7.6.39), id-MLDSA65-ECDSA-P256-SHA512 (OID 1.3.6.1.5.5.7.6.45), and id-MLDSA65-Ed25519-SHA512 (OID 1.3.6.1.5.5.7.6.48), among other composites. Section 10.4 recommends ML-DSA-44 + Ed25519 for performance/bandwidth-sensitive use cases. The P-256 composite public key concatenates the ML-DSA-65 public key and an uncompressed SEC 1 P-256 point; its signature concatenates the ML-DSA signature and DER Ecdsa-Sig-Value.
- **RFC 10082 (2026-11)** — Composite ML-DSA for CMS.
  - https://www.rfc-editor.org/rfc/rfc10082.html
  - CMS encodes each composite as one signature AlgorithmIdentifier in one SignerInfo. Parameters are absent. The CMS digest for .39, .45, and .48 is SHA-512 per RFC 10082 Table 1. Do not split the composite into separate SignerInfo entries or substitute a private algorithm identifier.

MajikPAdES can create PKCS#10 certificate signing requests from unlocked Majik Key slots, but it does not issue X.509 certificates or act as a CA. The issuing CA owns the certificate issuer DN, serial number, validity interval, certificate signature, and trust chain. The library consumes CA-issued certificates and can delegate issuance to MajikX509 or another PKI. A standardized OID does not itself imply Majik Key support, PAdES eligibility, or application interoperability.

## Time, revocation, and validation evidence

- **RFC 3161** — Time-Stamp Protocol (TSP), including TimeStampReq, TimeStampResp, TSTInfo, nonce, policy, and TSA certificate requirements.
  - https://www.rfc-editor.org/rfc/rfc3161.html
- **RFC 5816** — ESSCertIDv2 and SHA-256 certificate identifiers for CAdES/CMS signing-certificate attributes.
  - https://www.rfc-editor.org/rfc/rfc5816.html
- **ETSI EN 319 122-1 V1.3.1** — CAdES signature-time-stamp unsigned attribute and token requirements.
  - https://www.etsi.org/deliver/etsi_en/319100_319199/31912201/01.03.01_60/en_31912201v010301p.pdf
- **RFC 6960** — Online Certificate Status Protocol (OCSP).
  - https://www.rfc-editor.org/rfc/rfc6960.html
- **RFC 5280** — Certificate path and CRL validation.
  - https://www.rfc-editor.org/rfc/rfc5280.html

## Key design constraints to preserve

1. ETSI EN 319 142-1 V1.3.1 requires one CMS SignerInfo in each PAdES PDF signature.
2. The PDF ByteRange must cover the entire revision being signed except for the Contents space, with no unmapped bytes.
3. The PDF Contents entry contains DER-encoded CMS SignedData.
4. ETSI.CAdES.detached is the primary SubFilter for new PAdES signatures.
5. New PDF 2.0 signatures must not use MD5 or SHA-1.
6. RFC 10073/10082 provide standardized composite ML-DSA options, but composite component keys must be dedicated and must not be reused as standalone keys.
7. A standards-defined algorithm identifier does not prove that Majik Key supports the key lifecycle or that a particular PDF validator implements the algorithm. Capability and external application support must be independently tested.
8. Algorithm decisions for the initial design use ETSI TS 119 312 V2.2.1 (2026-12), subject to a fresh standards review before release.

## Standards change process

When a standard changes:
- record the previous and new published editions and publication status;
- identify normative changes to syntax, algorithms, profiles, and validation;
- update the pinned baseline only through an explicit design decision;
- add version-specific tests and preserve historical verification behavior;
- update ROADMAP.md, CHECKLIST.md, and the interoperability matrix;
- distinguish published normative standards from drafts, work items, and vendor documentation;
- never silently reinterpret a released protocol version using new requirements.
