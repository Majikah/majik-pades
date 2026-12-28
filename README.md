# MajikPAdES

**Standards-based PDF digital-signature interoperability for the Majik ecosystem.**

MajikPAdES is the PDF interoperability library for the Majik ecosystem. Its goal is to create and validate PDF signatures conforming to ETSI PAdES and the PDF digital-signature model defined by ISO 32000.

The library reuses the public low-level signing and verification primitives from [Majik Signature](https://github.com/Majikah/majik-signature) and key custody from [Majik Key](https://github.com/Majikah/majik-key), while maintaining an independent PDF/CMS implementation. Majik Key and Majik Signature are the authoritative sources for usable key/algorithm capabilities; MajikPAdES intersects those registries with standards mappings and ETSI policy rather than maintaining its own supported-algorithm catalogue. Majik's native MJKSIG canonical payload and envelope are not used as the PAdES signing payload.

## Project status

**Phases 0–7 have source implementations merged.** The B-B, B-T, B-LT, and B-LTA workflows and the paired Ed25519 + ML-DSA-65 workflow are present in source. The paired workflow uses one unlocked Majik Key account with both KeyId.ED25519 and KeyId.ML_DSA_65, and appends two ordinary PAdES signatures in separate incremental revisions, each with one CMS SignerInfo and its own matching X.509 certificate. This is not an RFC 10073 composite algorithm or a new ETSI baseline level.

The current API-consolidation work adds a Majik Signature-style MajikPAdES.sign() entry point, direct MajikKey account inputs, FileLike normalization, and a single DRY utility barrel. It does not change the underlying CMS/PDF signing rules or relax key/certificate/trust checks. Source and regression tests are being submitted for review; the branch's full test/build/package-smoke suite has not been executed. Phase 8 parser isolation, fuzzing, real PDFs/credentials, RFC 9882 vectors, live TSA/OCSP/CRL validation, and independent validator evidence remain release gates.

The repository contains the ESM/TypeScript package scaffold, public protocol facade, provider contracts, Majik adapters, immutable PAdES profile registry, capability resolver and pure utility exports. Phase 2 adds a bounded first-party ASN.1 codec, typed first-party CMS structures and attributes, strict ByteRange utilities, and a LibPDF parser/writer adapter that is installed as a direct dependency and loaded lazily when used.

LibPDF is used only for PDF parsing, PDF object operations, AcroForm fields/widgets and incremental serialization. MajikPAdES retains ownership of PDF signature semantics, ByteRange and Contents placeholder policy, ASN.1, CMS, algorithm policy and Majik cryptography. The seven support packages used internally by LibPDF are not copied into MajikPAdES direct dependencies. The parser resource-control and real signed/multi-revision fixture gates remain open; strict parsing and an input-byte cap do not provide complete decompression/allocation isolation.

Phase 3 adds B-B signing/verification, strict DER X.509 inspection, certificate/key binding, CMS signed-attribute signing, one-SignerInfo SignedData, incremental PDF embedding, and structured verification results. Ed25519 CMS signed attributes use SHA-512 as required by RFC 8419; signingCertificateV2 uses its separate default SHA-256 certificate hash. Phase 4 adds RFC 3161 request/response processing, nonce and policy correlation, signature-time-stamp unsigned attributes, TSA token signature and certificate-purpose validation, explicit TSA trust-path evaluation at genTime, and an HTTPS-first bounded TSA transport. Phase 5 adds B-LT augmentation and verification: a caller-supplied validation-material provider, explicit signer/TSA path and revocation decisions, DER validation data, and incremental PDF DSS persistence with PDF-version-aware VRI behavior. Phase 6 adds a distinct PDF /DocTimeStamp workflow, RFC 3161 ByteRange imprint validation, B-LTA archival verification, and renewal that persists prior timestamp-authority path certificates and OCSP/CRL evidence in DSS before applying the next timestamp. Embedded certificates are never implicitly trusted, and unknown revocation status is never reported as good. Runtime checks, live TSA/OCSP/CRL validation, real Majik credentials and PDFs, parser-hardening, independent vectors, and third-party interoperability evidence remain outstanding; source implementation alone does not establish PAdES conformance or platform compatibility.

See:

- [Master plan](MASTERPLAN.md)
- [Roadmap](ROADMAP.md)
- [Implementation checklist](CHECKLIST.md)
- [Phase 0 close-out](docs/architecture/phase-0-closeout.md)
- [Phase 1 implementation status](docs/architecture/phase-1-implementation-status.md)
- [Phase 2 implementation status](docs/architecture/phase-2-implementation-status.md)
- [Phase 3 implementation status](docs/architecture/phase-3-implementation-status.md)
- [Phase 4 implementation status](docs/architecture/phase-4-implementation-status.md)
- [Phase 5 implementation status](docs/architecture/phase-5-implementation-status.md)
- [Phase 6 implementation status](docs/architecture/phase-6-implementation-status.md)
- [Phase 7 implementation status](docs/architecture/phase-7-implementation-status.md)
- [Phase 8 security and release status](docs/architecture/phase-8-security-release-status.md)
- [Phase 8 security hardening plan](docs/superpowers/plans/2026-12-28-majik-pades-stage-8-security-hardening.md)
- [Security policy](SECURITY.md)
- [Ed25519 + ML-DSA-65 hybrid signing profile](docs/architecture/hybrid-signing-profile.md)
- [Stage 7 implementation plan](docs/superpowers/plans/2026-12-28-majik-pades-stage-7-implementation.md)
- [Dependency decisions and spike gates](docs/architecture/dependency-decisions.md)
- [PDF engine boundary and dependency policy](docs/architecture/pdf-engine-boundary.md)
- [Stage 1 implementation plan](docs/superpowers/plans/2026-12-28-majik-pades-stage-1-implementation.md)
- [Stage 2 implementation plan](docs/superpowers/plans/2026-12-28-majik-pades-stage-2-implementation.md)
- [Stage 3 implementation plan](docs/superpowers/plans/2026-12-28-majik-pades-stage-3-implementation.md)
- [Stage 4 implementation plan](docs/superpowers/plans/2026-12-28-majik-pades-stage-4-implementation.md)
- [Stage 5 implementation plan](docs/superpowers/plans/2026-12-28-majik-pades-stage-5-implementation.md)
- [Stage 6 implementation plan](docs/superpowers/plans/2026-12-28-majik-pades-stage-6-implementation.md)
- [Architecture design specification](docs/superpowers/specs/2026-12-28-majik-pades-design.md)
- [Standards references](docs/standards/references.md)
- [Interoperability matrix](docs/architecture/interoperability-matrix.md)
- [PAdES profiles and algorithm capability policy](docs/architecture/profile-model-and-algorithm-policy.md)
- [Core utilities architecture](docs/architecture/core-utils.md)
- [API simplification and DRY refactor status](docs/architecture/api-simplification-status.md)
- [Certificate enrollment and hybrid signer lifecycle](docs/architecture/certificate-enrollment-and-hybrid-signers.md)
- [Real-PDF E2E and interoperability test guide](test/e2e/README.md)
- [Platform interoperability strategy](docs/architecture/platform-interoperability.md)
- [Profiles and utilities design addendum](docs/superpowers/specs/2026-12-28-majik-pades-profiles-and-utils-design.md)

## RFC 10073 composite PAdES signing

Majik Key 1.5.0 and Majik Signature 2.4.0 provide dedicated RFC 10073 composite key identifiers and cryptographic handlers. MajikPAdES consumes those public APIs and keeps CMS/X.509 representation and ETSI profile-eligibility policy in this repository.

The ETSI-permitted ML-DSA-65 + ECDSA P-256 composite is available through the normal single-signer API:

```ts
import { KeyId } from "@majikah/majik-key";
import { MajikPAdES } from "@majikah/majik-pades";

const result = await MajikPAdES.sign(pdfFile, unlockedKey, {
  profile: "B-B",
  keyId: KeyId.COMPOSITE_ML_DSA_65_ECDSA_P256,
  certificate: compositeSignerCertificate,
  field: {
    name: "Composite-Signature-1",
    page: 0,
    rect: [0, 0, 200, 52],
  },
});
```

This selects one algorithm-level composite keypair and creates one CMS `SignerInfo` using OID `1.3.6.1.5.5.7.6.45`. The CMS digest algorithm is SHA-512. The signer certificate's SubjectPublicKeyInfo must identify the same composite algorithm and its public key must exactly match the composite public key in the Majik Key account.

The ML-DSA-44 + Ed25519 (`.39`) and ML-DSA-65 + Ed25519 (`.48`) composites remain registered for recognition and verification, but are not authorized for PAdES signing by the current ETSI policy mapping. Do not confuse this one-SignerInfo algorithm-level composite with the existing Ed25519 + standalone ML-DSA-65 Hybrid Standard workflow, which intentionally emits two PAdES signatures in separate incremental PDF revisions.

For low-level integrations, `createMajikPAdESAdapters(account)` returns a Majik Signature `MajikKeySignatureAdapter` and a PAdES-mapped `MajikSignatureAdapter` together. This avoids manually wiring account custody to the CMS/X.509 algorithm registry.

## Design principles

1. **Standards first.** Produce ordinary PDF signatures using the standardized PDF signature dictionary, CMS/CAdES SignedData, and PAdES baseline profiles. Do not invent a proprietary PDF signature encoding.
2. **Reuse Majik cryptography.** Use public low-level APIs exported by Majik Signature. Do not call its high-level native signing operation for PAdES documents.
3. **Keep key custody in Majik Key.** PAdES adapters request signing operations; they do not create a parallel private-key store.
4. **Keep protocols versioned.** Majik's protocol version governs API and policy evolution, not a proprietary payload inside the PDF.
5. **Be crypto-agile and fail closed.** Derive signing capabilities from the intersection of Majik Key's public algorithm registry, Majik Signature's public handler registry, valid CMS/X.509 mappings, certificate/key binding, and the applicable ETSI cryptographic policy. Do not maintain a duplicate algorithm catalogue or silently fall back.
6. **Keep PAdES profiles normative.** Expose ETSI-defined document-conformance levels separately from algorithm presets; use one shared conformance engine for signing, verification, inspection, and upgrade planning.
7. **Separate integrity from trust.** A valid cryptographic signature is not, by itself, proof that the certificate chains to a trusted authority or that the signer was authorized.
8. **Preserve PDF revisions.** Signing and later validation must respect incremental updates, ByteRange coverage, signature fields, and document permissions.

## High-level API

The high-level facade follows the static-and-instance convention used by Majik Signature. Pass a PDF as the Majik Signature FileLike type (Blob, File, Uint8Array, or ArrayBuffer) and pass the unlocked MajikKey account directly. Supply the matching end-entity X.509 certificate as a FileLike value:

    import { KeyId } from "@majikah/majik-key";
    import { MajikPAdES } from "@majikah/majik-pades";

    const result = await MajikPAdES.sign(pdfFile, unlockedKey, {
      profile: "B-B",
      keyId: KeyId.ED25519,
      certificate: signerCertificate,
      field: {
        name: "Signature-1",
        page: 0,
        rect: [0, 0, 180, 48],
      },
    });

The keyId is optional. When omitted, MajikPAdES selects an eligible key/certificate pair from the account. Selection is fail-closed and intersects Majik Key lifecycle metadata, a registered Majik Signature handler, the implemented CMS/X.509 mapping, certificate/public-key binding, and the selected PAdES profile and ETSI policy. Experimental algorithms require explicit opt-in; quantumResistanceRequired forbids a classical fallback. The account must be unlocked before signing begins.

The exact FileLike type is re-exported from Majik Signature. PAdES copies and normalizes inputs into bounded byte arrays before passing them to PDF, certificate, or cryptographic code. The result document remains a Uint8Array because the incremental PDF workflow produces a new PDF revision.

The paired standalone-key workflow takes the same account directly and keeps the two certificates explicit:

    const result = await MajikPAdES.signHybrid(pdfFile, unlockedKey, {
      certificates: {
        ed25519: ed25519Certificate,
        mlDsa65: mlDsa65Certificate,
      },
      ed25519: { profile: "B-B", field: ed25519Field },
      mlDsa65: { profile: "B-B", field: mlDsa65Field },
    });

Each certificate must match its corresponding key. Both keys and both operations are mandatory; there is no single-component fallback. Each signature is an ordinary PAdES signature in its own incremental revision.

### Certificate enrollment and reusable hybrid signer

Majik Key contains signing keypairs and can prove possession of their private keys. It is not a certificate authority and does not contain the external issuer identity, certificate serial number, validity period, or CA signing key.

Create a PKCS#10 certificate signing request for each account key you want certified. The returned `der` is a **CSR**, not an issued X.509 certificate; the suggested filename ends in `.csr.der`.

    const edRequest = await MajikPAdES.createCertificateSigningRequest(
      unlockedKey,
      {
        keyId: KeyId.ED25519,
        subject: {
          commonName: "Josef Fabian",
          organizationName: "Majikah Solutions OPC",
          countryName: "PH",
          emailAddress: "signing@example.com",
        },
      },
    );

    // Submit edRequest.der (or edRequest.pem) to your selected CA.
    // The CA returns an issued Ed25519 X.509 certificate in DER form.

For the paired Ed25519 + ML-DSA-65 workflow, create a second CSR using `KeyId.ML_DSA_65`, submit both requests to a CA that supports the relevant algorithms, and obtain two matching end-entity certificates. A CA may apply its own subject/extension policy; requesting the `digitalSignature` KeyUsage does not compel the CA to issue that extension.

Once the CA-issued DER certificates are available, bind them to the same unlocked Majik Key account:

    const hybridSigner = await MajikPAdES.signerFromKey(unlockedKey, {
      certificates: {
        ed25519: ed25519CertificateDer,
        mlDsa65: mlDsa65CertificateDer,
      },
    });

    const result = await MajikPAdES.signHybrid(pdfFile, hybridSigner, {
      ed25519: { profile: "B-B", field: ed25519Field },
      mlDsa65: { profile: "B-B", field: mlDsa65Field },
    });

`signerFromKey()` checks that both certificates use the expected public-key algorithms, contain a signing KeyUsage, and match the corresponding public keys in the account. It returns an ephemeral in-memory signer handle; it does not export private keys. Keep the Majik Key account unlocked while signing. Locking the account prevents further private-key operations through the handle.

The certificate's issuer DN, serial number, validity dates, signature, and trust chain come from the issuing CA's certificate. They are not inferred from Majik Key and are not accepted as arbitrary issuer-name strings. Embedded certificates are still not trust anchors: configure the appropriate external trust policy when validating signatures.

A self-signed certificate is a different workflow. It can be created by signing a certificate with the subject's own key, but it is not CA-issued and must only be trusted where an explicit relying-party policy installs that certificate as a trust anchor. This API deliberately provides CSR generation and CA-certificate binding rather than silently creating self-signed certificates.

The lower-level PAdESBaselineService remains available for applications that intentionally supply their own PAdESSigner provider contract. Most applications should use the account-first facade.

## Planned package

- Package: @majikah/majik-pades
- Module format: TypeScript / ESM
- Runtime floor: Node.js 22.12.0 or later
- Test framework: Vitest
- Protocol namespace: protocol/v1

The current package, provider and protocol boundaries are documented in the [architecture specification](docs/superpowers/specs/2026-12-28-majik-pades-design.md).

## Scope

The initial standards target is ETSI EN 319 142-1 V1.3.1 (2026-11), with profile support delivered incrementally:

- PAdES B-B: baseline PDF signature.
- PAdES B-T: trusted signature timestamp.
- PAdES B-LT: embedded validation material.
- PAdES B-LTA: archival document timestamps.

Cross-platform compatibility is a release requirement. Adobe Acrobat/Reader, LibreOffice, and the European Commission DSS are initial interoperability targets. See the [platform interoperability strategy](docs/architecture/platform-interoperability.md) for the bidirectional product/version/profile/algorithm test matrix. Container compatibility and cryptographic-algorithm compatibility are measured separately.

## License

The repository and package license will be finalized before the first implementation release.
