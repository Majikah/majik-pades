# Standards References

This file records the normative standards used by MajikPAdES. The implementation must check the current published edition and errata before each release. A reference in this list does not imply that the corresponding feature has been implemented.

## PDF and PAdES

- **ETSI EN 319 142-1 V1.3.1 (2026-11)** — PAdES building blocks and baseline signatures. This is the initial PAdES target. It defines B-B, B-T, B-LT, and B-LTA.
  - https://www.etsi.org/deliver/etsi_en/319100_319199/31914201/01.03.01_60/en_31914201v010301p.pdf
- **ETSI EN 319 142-2** — Additional PAdES signature profiles. Consult before adding profiles outside Part 1 baseline.
  - https://www.etsi.org/deliver/etsi_en/319100_319199/31914202/
- **ISO 32000-1** — PDF 1.7 document model and digital signatures.
- **ISO 32000-2:2020** — PDF 2.0. The edition was confirmed current by ISO in 2026.
  - https://www.iso.org/standard/75839.html
- **ETSI EN 319 122-1** — CAdES digital signatures and attributes used by PAdES.
  - https://www.etsi.org/

## CMS and signature algorithms

- **RFC 5652** — Cryptographic Message Syntax (CMS), including SignedData, SignerInfo, signed attributes, certificates, and countersignatures.
  - https://www.rfc-editor.org/rfc/rfc5652.html
- **RFC 8419** — Use of EdDSA in the Cryptographic Message Syntax (CMS).
  - https://www.rfc-editor.org/rfc/rfc8419.html
- **RFC 9882** — Use of ML-DSA in CMS.
  - https://www.rfc-editor.org/rfc/rfc9882.html
- **RFC 10082 (2026-11)** — Composite ML-DSA for CMS.
  - https://www.rfc-editor.org/rfc/rfc10082.html

## Certificates and composite algorithms

- **RFC 5280** — Internet X.509 Public Key Infrastructure certificate and CRL profile.
  - https://www.rfc-editor.org/rfc/rfc5280.html
- **RFC 9881** — ML-DSA algorithm identifiers for X.509 certificates and CRLs.
  - https://www.rfc-editor.org/rfc/rfc9881.html
- **RFC 10073 (2026-11)** — Composite ML-DSA for X.509/PKIX.
  - https://www.rfc-editor.org/rfc/rfc10073.html

Certificate issuance is not part of MajikPAdES. The library consumes certificates and delegates issuance to MajikX509 or another PKI.

## Creation and validation procedures

- **ETSI EN 319 102-1** — Procedures for creation and validation of AdES digital signatures. Consult the current published edition for the applicable creation and validation procedures; a PAdES level descriptor alone does not define the complete validation procedure.

## Time and validation evidence

- **RFC 3161** — Time-Stamp Protocol (TSP).
  - https://www.rfc-editor.org/rfc/rfc3161.html
- **RFC 6960** — Online Certificate Status Protocol (OCSP).
  - https://www.rfc-editor.org/rfc/rfc6960.html
- **RFC 5280** — Certificate and CRL validation.
  - https://www.rfc-editor.org/rfc/rfc5280.html
- **ETSI TS 119 312** — Cryptographic suites for electronic signatures and trust services. Consult the applicable edition for algorithm-policy decisions.
  - https://www.etsi.org/

## Key design constraints to preserve

1. ETSI EN 319 142-1 V1.3.1 requires one CMS SignerInfo in each PAdES PDF signature.
2. The PDF ByteRange must cover the entire revision being signed except for the Contents space, with no unmapped bytes.
3. The PDF Contents entry contains DER-encoded CMS SignedData.
4. ETSI.CAdES.detached is the primary SubFilter for new PAdES signatures.
5. New PDF 2.0 signatures must not use MD5 or SHA-1.
6. RFC 10073/10082 provide standardized composite ML-DSA options, but composite component keys must be dedicated and must not be reused as standalone keys.
7. A standards-defined algorithm identifier does not prove that a particular commercial PDF validator has implemented it. External validator support must be tested and recorded.

## Standards change process

When a standard is updated:
- record the old and new editions;
- identify normative changes to syntax, algorithms, profiles, and validation;
- add version-specific tests;
- preserve the ability to validate previously generated documents;
- update ROADMAP.md and the interoperability matrix;
- never silently reinterpret an existing protocol version using new requirements.
