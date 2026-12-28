# API Simplification and DRY Refactor Status

**Source status:** Implemented on the account-first API simplification branch for review.

**Verification status:** Unit and integration regression tests have been authored and updated. The branch has not yet had a local npm run check or package-smoke execution; no passing result is claimed.

## Public API

The common API now accepts the exact FileLike type exported by @majikah/majik-signature:

- Blob
- File
- Uint8Array
- ArrayBuffer

The high-level methods normalize those inputs into detached, bounded bytes before passing them to PDF parsing, certificate parsing, or cryptographic operations. The result is a Uint8Array containing the newly serialized PDF revision.

Standard signing accepts an unlocked MajikKey directly:

    const signed = await MajikPAdES.sign(pdfFile, unlockedKey, {
      profile: "B-B",
      certificate: signerCertificate,
      field: {
        name: "Signature-1",
        page: 0,
        rect: [0, 0, 180, 48],
      },
    });

The optional keyId selects one precise key. When omitted, the SDK searches only the account's eligible signing keys. The algorithm must pass all gates: Majik Key purpose, implementation and lifecycle state; Majik Signature registered handler; implemented CMS/X.509 mapping; certificate/public-key binding; PAdES profile eligibility; and the selected ETSI cryptographic policy. Experimental algorithms require explicit opt-in, and the quantum-resistance option fails rather than silently falling back.

The Ed25519 + ML-DSA-65 orchestration also accepts the account directly:

    const paired = await MajikPAdES.signHybrid(pdfFile, unlockedKey, {
      certificates: {
        ed25519: ed25519Certificate,
        mlDsa65: mlDsa65Certificate,
      },
      ed25519: { profile: "B-B", field: ed25519Field },
      mlDsa65: { profile: "B-B", field: mlDsa65Field },
    });

Both slots must be present and unlocked; both certificates must match their respective public keys. It remains a pair of ordinary PAdES signatures in separate incremental revisions, each with one CMS SignerInfo. There is no single-component fallback and no new composite algorithm claim.

PAdESBaselineService continues to expose the lower-level PAdESSigner provider contract for applications that deliberately supply their own signing providers. That extension boundary is separate from the simpler default facade.

## Certificate enrollment and hybrid signer lifecycle

The high-level facade exposes two related, deliberately separate operations:

- `MajikPAdES.createCertificateSigningRequest(account, { keyId, subject })` creates a PKCS#10 request in DER and PEM form, signed by the selected unlocked Majik Key slot as proof of possession. It includes the subject distinguished name, the public key and a requested critical `digitalSignature` KeyUsage extension.
- `MajikPAdES.signerFromKey(account, { certificates })` accepts the two DER X.509 certificates returned by a CA and binds them to the account's Ed25519 and ML-DSA-65 slots after exact SubjectPublicKeyInfo AlgorithmIdentifier (OID and parameters), signing-KeyUsage, and exact public-key correspondence checks.

The first operation returns a `.csr.der` file payload, not an issued certificate. A CSR has no CA issuer DN, CA-assigned serial number, validity interval, or CA certificate signature. Those are assigned by the certificate authority when it issues the certificate. The requested KeyUsage extension is a request and is subject to CA policy.

The resulting `PAdESHybridSigner` is an ephemeral in-memory pair of ordinary signer providers bound to the same Majik Key account. It does not store private-key bytes. `MajikPAdES.signHybrid()` accepts either the account plus both certificates, or the reusable signer handle. Locking the account invalidates further signing through the handle.

Self-signed X.509 generation is intentionally not conflated with CA enrollment. A self-signed certificate can be useful in controlled test or explicitly pinned environments, but it is not a publicly issued identity. Relying parties must separately configure it as an explicit trust anchor. The API does not fabricate issuer names or treat a self-asserted certificate as trusted.

## DRY and utility changes

- A single src/core/utils/index.ts barrel exposes the stable utility surface.
- normalizeToBytes() reuses the Majik Signature FileLike type and enforces both declared and materialized byte ceilings.
- createPAdESSignOptions() snapshots public request data, validates the profile and scalar options, and delegates field validation to the existing constructor.
- Payload and parsing helpers delegate to canonical CMS and PDF modules; no second ASN.1, CMS, or PDF parser/encoder was introduced.
- inspectPAdESDocumentSnapshot() summarizes an already parsed immutable snapshot and does not make trust decisions.
- planPAdESUpgrade() returns the evidence operations required to move between validated baseline levels; service/provider APIs execute those operations.
- Repeated own-data-record and dense-array readers are shared under src/core/security; byte comparisons, Contents padding validation, and diagnostic formatting use shared helpers.
- Root-level utility exports reuse the ./utils barrel. package.json retains the exact ./utils declaration/import/default targets requested by the utility design.

No generic migration module has been added because there is no concrete versioned persisted configuration or unsigned request format to migrate. A speculative migration function would create a compatibility contract without a source schema. When such a schema exists, migrations must be pure and must never modify signed PDF revisions.

## Security boundaries preserved

- High-level sign rejects locked or non-MajikKey accounts before file and certificate processing.
- The paired workflow checks both key slots, matching handlers, and CMS mappings before certificate work or PDF mutation. The versioned handler performs this preflight before lazy PDF backend initialization.
- Certificate/public-key correspondence remains mandatory and is checked by the capability resolver and baseline service.
- Embedded certificates remain evidence, never implicit trust anchors.
- CMS signed attributes, DER encoding, PDF ByteRange, Contents reservation, incremental revision logic, TSA/OCSP/CRL validation and profile evaluation remain owned by their existing domain modules.
- Raw private-key bytes are not cached by the adapter; temporary operation copies remain zeroized by the existing key-custody boundary.
- Package-owned hard byte and collection ceilings remain in force.

## Review and verification gates

- Review source and public declaration compatibility.
- Run npm run type-safety, npm run typecheck, npm test, npm run build, npm run package:smoke, and npm run check on Node.js 22.12.0+.
- Exercise the facade with live unlocked Majik Key accounts, real matching X.509 certificates, and actual PDF fixtures.
- Retain all existing RFC 9882, TSA, DSS, trust, parser-isolation, and independent validator requirements.

This refactor is not a PAdES conformance or interoperability claim. Phase 8 remains open until its runtime, real-document, parser-security, cryptographic-vector, and independent validation gates are completed.
