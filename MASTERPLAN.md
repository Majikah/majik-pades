# MajikPAdES Master Plan

**Project stage:** Architecture and planning  
**Design specification:** docs/superpowers/specs/2026-12-28-majik-pades-design.md

## Mission

Build a standards-compliant PDF signing and verification library that uses Majik's algorithm-agile cryptographic engine and key management while producing ordinary PDF/CMS/PAdES artifacts understood by independent validators.

MajikPAdES is an interoperability layer, not a replacement for Majik Signature.

## Core architecture decisions

| Area | Decision |
|---|---|
| Cryptographic source | Reuse public low-level APIs from @majikah/majik-signature |
| Key custody | Reuse @majikah/majik-key |
| Signing payload | PDF ByteRange digest placed into CMS signed attributes; sign the DER signed-attributes SET |
| Native Majik payload | Never use it as the PAdES signing input |
| PDF signature encoding | ISO 32000 signature dictionary with DER CMS/CAdES SignedData |
| Primary SubFilter | ETSI.CAdES.detached |
| Baseline | ETSI EN 319 142-1 V1.3.1 (2026-11) |
| Revision handling | Incremental PDF updates; preserve previous revisions |
| PAdES signer count | Exactly one SignerInfo per PDF signature |
| Multi-party document signing | Separate sequential PDF signatures/revisions |
| Hybrid signing | Standardized composite algorithm in one SignerInfo, only with dedicated composite keys, provider support, applicable ETSI crypto-suite eligibility, and independent validator evidence |
| Certificate issuance | Outside this package; consume certificates from MajikX509 or another PKI |
| Trust | Explicit trust policy/provider; embedded certificates are not trust anchors |
| Versioning | Majik protocol version, package SemVer, ETSI edition, and PDF version are tracked separately |

## Dependency strategy

Use @majikah/majik-signature and @majikah/majik-key as peer dependencies. Use public exports only. The SDK must not duplicate cryptographic algorithms already provided by Majik Signature.

PDF parsing/incremental writing and ASN.1 DER/BER processing are behind adapters. A short implementation spike will select concrete libraries only after they pass security and interoperability criteria.

## Release architecture

### Stage 0 — Architecture and repository foundation

Deliver:
- Design specification.
- Standards reference inventory.
- Exact target folder structure.
- Master plan, roadmap, checklist, and PR template.
- Repository guidance and interoperability matrix.

### Stage 1 — Protocol and adapter foundation

Deliver:
- TypeScript ESM package scaffold.
- MajikPAdES facade and protocol-handler registry.
- Provider contracts.
- Majik Signature and Majik Key adapters.
- AlgorithmIdentifier and digest registries.
- PDF backend and ASN.1 codec interfaces.
- Independent dependency-selection spikes.

### Stage 2 — PDF and CMS foundation

Deliver:
- Bounded PDF parser.
- Incremental writer.
- Signature field and signature dictionary model.
- ByteRange generation and strict verification.
- CMS ContentInfo, SignedData, SignerInfo, and signed attributes.
- Strict DER encoding and bounded parsing.
- Independent CMS test vectors.

### Stage 3 — PAdES B-B

Deliver:
- ETSI.CAdES.detached.
- Standards-required signed attributes.
- Certificate binding.
- Single SignerInfo enforcement.
- Signing and verification with Majik-backed supported algorithms.
- Independent validator compatibility evidence.

### Stage 4 — Trusted time (B-T)

Deliver:
- RFC 3161 TSA client/provider interface.
- Signature timestamp attribute.
- Timestamp-token validation.
- Failure, timeout, malformed response, and untrusted TSA handling.

### Stage 5 — Long-term validation (B-LT)

Deliver:
- Certificate-chain collection.
- OCSP/CRL evidence acquisition and validation.
- PDF DSS and applicable VRI structures.
- Embedded validation evidence and B-LT conformance tests.

### Stage 6 — Archival validation (B-LTA)

Deliver:
- Document timestamps.
- Archive timestamp renewal.
- Evidence-preservation checks.
- B-LTA conformance and revision tests.

### Stage 7 — Composite hybrid signatures

Deliver only after cross-repository prerequisites:
- Dedicated composite key identifiers and key lifecycle in Majik Key.
- Composite algorithm handlers in Majik Signature.
- RFC 10073 X.509 and RFC 10082 CMS support.
- PAdES integration using one composite AlgorithmIdentifier and one SignerInfo.
- Independent validator verification for the exact composite profile.

The existing Ed25519 + ML-DSA-87 standalone key combination must not be relabelled as a standardized Composite ML-DSA key. The first currently defined ML-DSA/Ed25519 composite profile is ML-DSA-65 + Ed25519; it needs dedicated component key material. Composite support is not advertised as PAdES-conformant until it also satisfies the applicable ETSI TS 119 312 cryptographic suite and passes independent validator testing.

### Stage 8 — External interoperability and release hardening

Deliver:
- Interoperability matrix with named validator versions.
- Adversarial PDF/CMS corpus.
- Streaming and large-file limits.
- Package/API documentation.
- Security and release review.

## Architectural guardrails

1. No proprietary Majik PDF SubFilter or private PAdES wire payload.
2. No direct use of Majik's high-level canonical-payload signing flow for PAdES.
3. No mutation of already signed PDF revisions.
4. No multiple SignerInfo entries within one PAdES PDF signature.
5. No arbitrary hybrid composition or private composite OIDs.
6. No reuse of standalone key material as a Composite ML-DSA key.
7. No trust decision based solely on an embedded certificate.
8. No unsupported-algorithm fallback.
9. No PAdES level claim without a complete normative conformance check.
10. No interoperability claim based solely on a Majik-to-Majik round trip.

## Target repository structure

The canonical file-by-file tree is in the design specification, section 15. At the top level the intended project is:

- .github/: pull request template.
- docs/architecture/: integration, hybrid, PDF revision, verification, and interoperability guidance.
- docs/standards/: normative references.
- docs/superpowers/specs/: approved design.
- docs/superpowers/plans/: implementation task plan created after design approval.
- src/protocol/: versioned public protocol handlers.
- src/core/: ASN.1, CMS, PDF, PAdES profiles, crypto provider registry, certificate/trust evidence, timestamps, DSS, validation, streaming, and security.
- src/adapters/: Majik Signature, Majik Key, X.509, TSA, and PDF backend adapters.
- test/: unit, integration, conformance, security, vectors, and fixtures.
- scripts/: security lint and package smoke checks.

## Completion criteria

The project is not considered PAdES-ready until supported profiles are validated with independent tools. Internal round-trip tests are necessary but not sufficient. Every release must publish the exact ETSI edition, PDF version, algorithms, PAdES levels, and third-party validators tested.
