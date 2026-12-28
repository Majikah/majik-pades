# Phase 1 Implementation Status

**Status:** Source implementation and regression tests authored; runtime verification and dependency selection are pending.
**Branch:** feat/phase-1-protocol-adapter-foundation
**Baseline:** Phase 0 merged to main in PR #4.

## Implemented in this change

### Package and public surface

- TypeScript ESM package scaffold targeting Node.js 22.12.0+, strict NodeNext compilation, declaration output and Vitest.
- Mandatory strong-typing enforcement: explicit noImplicitAny, source-and-test typecheck configuration, and a compiler-API guard against explicit/inferred any.
- Root package, ./profiles, and ./utils export maps.
- Public MajikPAdES facade and protocol version constant.
- Immutable protocol handler registry with duplicate/invalid version rejection and frozen handler snapshots.
- Registered MajikPAdESV1 shell. Signing and verification throw explicit UnsupportedOperationError; no placeholder signatures are generated.

### Providers and adapters

- Signature, key, certificate, trust, TSA, PDF backend and ASN.1 codec contracts.
- Signature-provider registry with immutable provider snapshots.
- Majik Signature adapter composed from its public handler registry and low-level handler contract.
- Majik Key adapter composed from public MajikKey, KeyId, and KEY_ALGORITHMS exports.
- Key references contain identifiers only. Private bytes are copied into a per-operation temporary buffer and that temporary copy is zeroized in finally.

**Custody limitation:** The current public Majik Key getPrivateKey(KeyId) API returns a live account-owned buffer. The adapter must not wipe that returned buffer because it belongs to the Majik Key store. It makes and wipes its own working copy; the account remains responsible for locking and clearing its source key material.

### Profiles, algorithm policy and utilities

- Canonical immutable ETSI B-B, B-T, B-LT and B-LTA descriptors.
- A single canonical profile registry exposed from the ./profiles subpath.
- CMS/X.509 AlgorithmIdentifier and digest registries for Ed25519 and ML-DSA-44/-65/-87, including exact absent-parameter matching.
- ML-DSA OIDs are mapped for parsing/encoding but are not enabled as standalone PAdES signing algorithms; ETSI requires ML-DSA to be used in a hybrid signature. A quantum-resistant policy also denies standalone EdDSA.
- Fail-closed capability resolution across Majik Key metadata, Majik Signature handlers, standards mappings, certificate key algorithm, digitalSignature key usage, certificate/public-key match and the pinned ETSI edition. Experimental algorithms are excluded unless explicitly enabled.
- Pure byte, Base64, bounded stream collection and immutable input-constructor utilities.

The initial OID mapping table is a standards mapping registry, not a duplicate Majik Key algorithm inventory. Presence in that mapping alone never makes a key eligible.

### Tests authored

Regression tests cover:
- Canonical profile ordering and immutability.
- Protocol registry behavior, facade delegation and explicit unsupported V1 operations.
- Provider-registry duplicate handling and immutable snapshots.
- Algorithm OID lookup, unsupported parameters and digest references.
- Stable/experimental capability policy, rejection of standalone ML-DSA, quantum-resistance context handling, missing handler/mapping, non-signature keys, certificate key mismatch and key usage.
- Majik Signature low-level byte pass-through and algorithm binding.
- Majik Key temporary private-key copy and zeroization on success and failure.
- Byte/Base64/stream/input-constructor behavior and public root exports.
- Strong-typing guard coverage for source and test declarations; execution remains pending with the aggregate npm run check.

## Not yet verified

The authoring environment exposed the repository through GitHub's source-control API but did not provide a checkout with Node/npm execution. Therefore the following commands have not been run, and no passing status is claimed:

    npm install
    npm run typecheck
    npm test
    npm run build
    npm run package:smoke

No package lockfile was generated. Direct toolchain and Majik SDK versions are pinned in package.json, but transitive dependency resolution still needs to be captured by the chosen package manager before a release.

## Explicitly not implemented in Phase 1

- A concrete PDF parser or incremental PDF writer.
- A concrete ASN.1 DER/BER codec.
- PDF revision parsing or mutation, ByteRange creation, CMS encoding, signed attributes or SignerInfo serialization.
- PAdES PDF signing or verification.
- Certificate parsing, X.509 issuance, certificate-path validation or revocation checking.
- RFC 3161 network client or timestamp-token validation.
- Adobe, LibreOffice, DSS or independent-validator interoperability testing.
- PAdES conformance claims or release readiness.

## Remaining Stage 1 gates

1. Run installation, typecheck, all unit/integration tests, build and package-subpath smoke tests in a real Node.js 22.12.0+ checkout; fix any failures.
2. Execute the PDF incremental-update spike against the documented fixture corpus. Select a backend only after prior signed revision bytes are proven unchanged.
3. Execute the ASN.1 DER/BER vector spike with strict resource limits. Select a codec only after the full acceptance matrix passes.
4. Record exact candidate versions, licenses, test outputs, fixture hashes and rejected alternatives in dependency-decisions.md.

**Stage 1 is not marked Complete in this PR.** The implementation work is submitted for review; the remaining execution and dependency evidence is required before the roadmap can be closed. Later PDF/CMS and PAdES stages remain separate.
