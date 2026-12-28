# MajikPAdES Ed25519 + ML-DSA-65 Hybrid Signing Profile

## Purpose

The MajikPAdES hybrid profile uses one existing Majik Key account containing two standalone signing keys:

`SIGNATURE_PROFILE_PADES_ED25519_MLDSA65 = [KeyId.ED25519, KeyId.ML_DSA_65]`

This is an application-level orchestration profile owned by MajikPAdES. It is not a newly standardized signature algorithm, an RFC 10073 Composite ML-DSA algorithm, or an ETSI PAdES baseline level.

## Signing model

The public `signHybrid` API accepts one unlocked Majik Key account and two end-entity X.509 certificates. Majik Key's default core key set includes Ed25519 but does not include ML-DSA-65, so a new account must be created with `{ keys: [KeyId.ML_DSA_65] }`, or an existing account must add that key with `account.addKeys([KeyId.ML_DSA_65], mnemonic, passphrase)` (after migrating legacy-KDF accounts when required). The certificates are separate because each standalone public key has its own SubjectPublicKeyInfo algorithm.

Before any certificate or PDF operation, MajikPAdES checks that the account has both keys, both Majik Key registry entries are implemented signature algorithms, and the account is unlocked.

The service then appends two signatures:

1. Ed25519, with its matching certificate, in a new PDF revision.
2. ML-DSA-65, with its matching certificate, in the next incremental revision.

Each PDF signature is a standard PAdES signature with one CMS SignerInfo. The second revision preserves the first signature's signed bytes. The final combined outcome is successful only when both component signatures are valid.

## PAdES baseline levels

Both component options must select the same supported baseline level. The initial hybrid API supports B-B and B-T. B-T requires a complete independent RFC 3161 timestamp policy for each signature, so callers supply a timestamp configuration for each component.

## CMS algorithm identifiers

| Component | Signature OID | CMS digest | Parameters |
|---|---|---|---|
| Ed25519 | `1.3.101.112` | SHA-512 | Absent |
| ML-DSA-65 | `2.16.840.1.101.3.4.3.18` | SHA-512 | Absent |

RFC 9882 specifies pure-mode ML-DSA for CMS signed attributes and requires SHA-512 support. SHA-512 is a suitable digest for ML-DSA-65; SHA-256 is not in the ML-DSA-65 digest set. ML-DSA signature AlgorithmIdentifier parameters must be absent.

## Verification

`verifyHybrid` receives the two signature field names. It uses the normal PAdES verifier for both signatures, requires the Ed25519 and ML-DSA-65 OIDs in their respective fields, and returns the full component reports. The combined status is valid only when both reports are valid. A missing or duplicate component field, wrong OID, invalid signature, or unsupported algorithm cannot be treated as a successful hybrid result.

## Scope boundaries

- Majik Key remains responsible for key lifecycle and private-key custody.
- Majik Signature remains responsible for the standalone Ed25519 and ML-DSA-65 low-level signature handlers.
- MajikPAdES owns the hybrid orchestration, certificate pairing, PAdES baseline eligibility, CMS integration, PDF incremental revisions, and combined verification.
- No Majik Key or Majik Signature source changes or package releases are required.
- RFC 10073 composite OIDs .39, .45 and .48 remain separate algorithm identifiers and are not used by this profile. The .45 ML-DSA-65 + ECDSA P-256 composite retains separate PAdES profile eligibility; its implementation remains blocked by the absence of a released dedicated Majik Key composite key and Majik Signature handler.

## Interoperability status

Source implementation does not establish external compatibility. Run repository checks, verify real PDFs with an independent PAdES validator, and record the exact validator version, ETSI edition, PDF version, algorithms, and test direction before making compatibility claims.
