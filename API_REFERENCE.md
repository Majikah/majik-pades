# API Reference

This page describes the public API exposed by `@majikah/majik-pades`. The package includes TypeScript declaration files. Public declarations are also documented with JSDoc in the source.

For complete integration workflows, see the [Installation Guide](INSTALLATION_GUIDE.md). For X.509/PKIX adapter details, see [MajikX509 Integration](docs/MAJIKX509_INTEGRATION.md). For design and security constraints, see [Architecture](docs/ARCHITECTURE.md) and [Security](SECURITY.md).

## Package requirements

- ESM package.
- Node.js `>=22.12.0`.
- TypeScript declarations are included.
- Runtime dependencies: `@libpdf/core`, `@majikah/majik-key`, `@majikah/majik-signature`, and `@majikah/majik-x509`.

All four packages are direct runtime dependencies of MajikPAdES. The install command also names Majik Key explicitly because application code imports its API; application projects should list packages they import directly in their own dependency manifest.

Install:

```bash
npm install @majikah/majik-pades @majikah/majik-key
```

## Main entry point

```ts
import { MajikPAdES } from "@majikah/majik-pades";
```

The main facade is `MajikPAdES`. It delegates calls to the selected versioned protocol handler. The static `MajikPAdES.currentProtocolVersion` property identifies the default wire-protocol version. The protocol version is independent of the npm package version and the ETSI standard edition.

### `MajikPAdES`

#### Constructor

```ts
new MajikPAdES(
  protocolVersion?: number,
  registry?: ProtocolHandlerRegistry,
)
```

- `protocolVersion`: protocol handler version to use. Defaults to the current protocol.
- `registry`: immutable protocol registry. Defaults to `PADES_PROTOCOL_REGISTRY`.

Most applications should use the static methods, which use the default registry.

#### `MajikPAdES.sign()`

```ts
static sign(
  document: FileLike,
  account: MajikKey,
  options: PAdESSignOptions,
): Promise<PAdESSignResult>
```

Creates one PAdES signature in a new incremental PDF revision.

- `document`: PDF bytes or another supported `FileLike` input.
- `account`: unlocked Majik Key account containing an eligible signing key.
- `options`: profile, field placement, matching certificate, and optional algorithm/timestamp policy.

The signer certificate must be an end-entity X.509 certificate whose public key matches the selected key in the account. Key selection is fail-closed. Experimental algorithms require explicit opt-in and must still pass the standards, handler, and certificate checks.

#### `MajikPAdES.verify()`

```ts
static verify(
  document: FileLike,
  options?: PAdESVerifyOptions,
): Promise<readonly PAdESVerificationReport[]>
```

Finds and verifies the PDF signatures in the input. Returns one report per recognized signature. It does not equate a valid cryptographic signature with a trusted signer certificate. Supply a `signatureProviders` entry matching each CMS signature algorithm you expect to verify; MajikPAdES does not automatically enable every installed handler. For Majik-managed algorithms, build these providers with `createMajikPAdESAdapters(account).signatureAdapter.list()`, or supply compatible custom providers. Without a matching provider, the cryptographic status is `unsupported`.

#### `MajikPAdES.createCertificateSigningRequest()`

```ts
static createCertificateSigningRequest(
  account: MajikKey,
  options: PAdESCertificateSigningRequestOptions,
): Promise<PAdESCertificateSigningRequest>
```

Creates a signed PKCS#10 request for a key in an unlocked Majik Key account. The result is a CSR, not an issued X.509 certificate. The certificate authority controls certificate issuance and certificate extensions.

#### `MajikPAdES.signerFromKey()`

```ts
static signerFromKey(
  account: MajikKey,
  options: PAdESHybridSignerOptions,
): Promise<PAdESHybridSigner>
```

Checks and binds the Ed25519 and ML-DSA-65 certificates to the corresponding key slots in an unlocked Majik Key account. Returns an ephemeral in-memory handle; it does not export private-key bytes and is not a CA.

#### `MajikPAdES.signHybrid()`

```ts
static signHybrid(
  document: FileLike,
  signerOrAccount: MajikKey | PAdESHybridSigner,
  options: PAdESHybridSignOptions,
): Promise<PAdESHybridSignResult>
```

Creates the Ed25519 signature first and the ML-DSA-65 signature second, each in its own incremental PDF revision. Pass either an unlocked account plus both certificates in `options.certificates`, or a previously created `PAdESHybridSigner`. Each component must use a matching certificate and eligible PAdES settings.

#### `MajikPAdES.verifyHybrid()`

```ts
static verifyHybrid(
  document: FileLike,
  options: PAdESHybridVerifyOptions,
): Promise<PAdESHybridVerificationReport>
```

Verifies the two named component signature fields. The combined status is valid only when both required component signatures pass. This API describes a two-signature orchestration profile, not an RFC 10073 composite algorithm.

## Main option and result types

### `PAdESSignOptions`

Extends `PAdESBaselineSignOptions`.

| Property | Type | Required | Description |
| --- | --- | --- | --- |
| `profile` | `"B-B" \| "B-T"` | Yes | Baseline level for the signature creation operation. |
| `field` | `PdfSignatureFieldOptions` | Yes | PDF signature widget name, page, rectangle, and optional descriptive text. |
| `certificate` | `FileLike` | Yes | DER-encoded signer certificate or supported binary file input. |
| `keyId` | Majik Key `KeyId` | No | Select one exact key. When omitted, an eligible key/certificate pair is selected. |
| `contentsCapacity` | `number` | No | CMS placeholder reservation in bytes. |
| `allowExperimentalAlgorithms` | `boolean` | No | Explicitly allows registry-marked experimental algorithms to be considered. |
| `quantumResistanceRequired` | `boolean` | No | Requires an eligible post-quantum-capable policy path; no classical fallback is permitted. |
| `timestamp` | `PAdESTimestampOptions` | For B-T | Complete RFC 3161 transport, validation, and trust configuration. |

B-B does not use a timestamp option. B-T must be supplied with a complete timestamp policy.

### `PAdESVerifyOptions`

| Property | Type | Description |
| --- | --- | --- |
| `trustProvider` | `TrustProvider` | Caller-selected certificate-path and trust implementation. |
| `trustAnchors` | `readonly Uint8Array[]` | Explicit trust-anchor certificates. Embedded certificates are not anchors. |
| `intermediates` | `readonly Uint8Array[]` | Additional intermediate certificates. |
| `validationTime` | `Date` | Explicit time for certificate-path policy. |
| `signatureProviders` | `readonly SignatureProvider[]` | Public-key verification providers enabled by the caller. |
| `additionalPermittedAlgorithms` | `readonly AlgorithmIdentifier[]` | Explicit external algorithm identifiers for verification providers. |
| `allowExperimentalAlgorithms` | `boolean` | Allows the caller to opt in to supported experimental algorithms. |
| `timestampSignatureProviders` | `readonly SignatureProvider[]` | Providers used to verify TSA token signatures. |
| `timestampTrustProvider` | `TrustProvider` | Trust policy for timestamp-authority certificates. |
| `timestampTrustAnchors` | `readonly Uint8Array[]` | Explicit TSA trust anchors. |
| `timestampIntermediates` | `readonly Uint8Array[]` | Additional TSA intermediates. |

The `signatureProviders` option is required for cryptographic verification of algorithms for which the application expects a positive result. Provider selection uses the exact CMS signature AlgorithmIdentifier; a provider for a different algorithm or parameter set will not be used.

### `PAdESSignResult`

| Property | Type | Description |
| --- | --- | --- |
| `document` | `Uint8Array` | Signed PDF bytes. |
| `profile` | `PAdESProfileId` | Profile used for the signature. |
| `signatureFieldName` | `string` | Name of the created PDF signature field. |
| `signatureAlgorithm` | `AlgorithmIdentifier` | CMS signature algorithm identifier. |
| `digestAlgorithm` | `AlgorithmIdentifier` | Digest algorithm identifier. |
| `revision` | `number` | Incremental PDF revision created by the operation. |

### `PAdESVerificationReport`

| Property | Type | Description |
| --- | --- | --- |
| `signatureFieldName` | Optional string | Signature field name when identified. |
| `pdfIntegrity` | `VerificationStatus` | Whether the signed PDF byte ranges and document integrity are valid. |
| `cryptographicSignature` | `VerificationStatus` | Whether the CMS signature verifies. |
| `certificatePath` | `VerificationStatus` | Certificate path/trust result under the supplied policy. |
| `revocation` | `VerificationStatus` | Revocation conclusion. |
| `timestamp` | `VerificationStatus` | Timestamp validation result. |
| `profileId` | Optional `PAdESProfileId` | Profile identified for the signature. |
| `profileEdition` | `string` | ETSI edition used for the profile evaluation. |
| `profileConformance` | `VerificationStatus` | PAdES profile result. |
| `documentModifications` | `VerificationStatus` | Status of changes after the signed revision. |
| `overall` | `VerificationStatus` | Combined cryptographic/PAdES result; it does not replace certificate trust. |
| `signatureAlgorithm` | Optional `AlgorithmIdentifier` | Signature algorithm when recognized. |
| `digestAlgorithm` | Optional `AlgorithmIdentifier` | Digest algorithm when recognized. |
| `diagnostics` | `readonly PAdESDiagnostic[]` | Stable diagnostic messages and severities. |

`VerificationStatus` is one of `"valid"`, `"invalid"`, `"indeterminate"`, or `"unsupported"`.

## Certificate request API

### `PAdESCertificateSigningRequestOptions`

| Property | Type | Description |
| --- | --- | --- |
| `keyId` | Majik Key `KeyId` | Signing key slot to certify. |
| `subject` | `PAdESCertificateRequestSubject` | Requested X.500 subject name. |
| `allowExperimentalAlgorithms` | `boolean` | Optional opt-in for an otherwise eligible experimental key. |

`PAdESCertificateRequestSubject` requires `commonName`. It also supports `organizationName`, `organizationalUnitName`, `countryName`, `stateOrProvinceName`, `localityName`, `emailAddress`, and `serialNumber`. Country names use uppercase two-letter ISO 3166-1 alpha-2 codes.

### `PAdESCertificateSigningRequest`

Returns:

- `der`: DER-encoded PKCS#10 request bytes.
- `pem`: PEM representation of the same request.
- `fileName`: suggested request filename.
- `keyId`: Majik Key slot used for proof of possession.
- `signatureAlgorithm`: CSR signature algorithm identifier.
- `subject`: validated subject snapshot.

The caller submits this request to a CA and obtains the issued certificate separately.

## Hybrid signing API

### `PAdESHybridSignerOptions`

Contains `certificates.ed25519` and `certificates.mlDsa65`. Each certificate must match its own standalone key slot.

### `PAdESHybridSignOptions`

Contains the per-component baseline signing settings:

- `certificates`: required when passing a Majik Key account; omit when passing a `PAdESHybridSigner`.
- `ed25519`: first signature configuration.
- `mlDsa65`: second signature configuration.

Both components must use the same supported baseline level. B-T needs a complete timestamp configuration for both signatures.

### `PAdESHybridSigner`

An ephemeral account-bound pair of signers. It exposes `ed25519`, `mlDsa65`, and `assertUnlocked()`. It is not serializable and does not contain exported private-key bytes.

### Results

`PAdESHybridSignResult` contains the final `document`, hybrid `profile`, `requiredKeyIds`, and individual signature results.

`PAdESHybridVerificationReport` contains the Ed25519 report, ML-DSA-65 report, and a combined `overall` value. Both reports must be valid for the combined result to be valid.

## PAdES profiles

`PAdESProfileId` is:

```ts
type PAdESProfileId = "B-B" | "B-T" | "B-LT" | "B-LTA";
```

The built-in descriptors are exported as `PADES_PROFILES`, with the shared `PADES_PROFILE_REGISTRY`. Helpers include:

- `getPAdESProfile(id)`
- `requirePAdESProfile(id)`
- `listPAdESProfiles()`
- `isPAdESProfileId(value)`

A profile is a document-conformance level, not an algorithm preset.

## Providers, services, and diagnostics

The root entry point also exports lower-level contracts for applications that need custom integration:

- `PAdESProtocolHandler` and `ProtocolHandlerRegistry`: versioned facade extension points.
- `SignatureProvider`, `SignatureProviderRegistry`, `KeyProvider`, and `SigningKeyReference`: cryptographic and key-custody contracts.
- `MajikX509CertificateProvider`: adapts MajikX509 DER/X.509 parsing and public-key matching to the PAdES certificate-provider contract. `NodeX509CertificateProvider` remains as a deprecated compatibility alias.
- `MajikX509TrustProvider`: adapts MajikX509 RFC 5280 path validation to the PAdES trust-provider contract. Trust anchors and validation time remain explicit; revocation evidence processing remains application-supplied.
- `MajikX509TrustProviderOptions` and `MajikX509RevocationEvidenceVerifier`: path, signature, resource, and revocation configuration.
- `CertificateProvider`, `TrustProvider`, `TrustValidationInput`, and `TrustValidationResult`: certificate parsing and trust boundaries.
- `PAdESValidationMaterialProvider` and related request/result types: caller-provided certificates and revocation evidence for long-term validation.
- `TsaProvider`, `HttpTsaProvider`, timestamp request/info types, and token-validation contracts: RFC 3161 support.
- `PdfBackend`, PDF snapshots, signature field options, ByteRange helpers, and PDF limits: PDF parser/writer boundary.
- ASN.1 codec types and strict codec, CMS structures/encoders/validators, and diagnostic types.
- `PAdESBaselineService`, `PAdESHybridSigningService`, `PAdESLongTermValidationService`, `PAdESDocumentTimeStampService`, and `PAdESArchivalValidationService`: lower-level operation services.
- `MajikKeyAdapter`, Majik Signature adapters, and the LibPDF adapter: built-in integration layers.
- Stable error codes and error classes from `core/errors`.

The API Reference focuses on public integration points. The JSDoc comments in the package declarations provide the detailed contract for each exported helper and lower-level type.

## Package subpath exports

| Import path | Main contents |
| --- | --- |
| `@majikah/majik-pades` | Facade, protocol registry, profiles, provider contracts, services, adapters, errors, and utility exports. |
| `@majikah/majik-pades/profiles` | Canonical profile descriptors, registry, and lookup helpers. |
| `@majikah/majik-pades/utils` | Bounded byte/file utilities, CMS/PDF helpers, inspection, and upgrade planning. |
| `@majikah/majik-pades/asn1` | ASN.1 types, limits, and strict codec. |
| `@majikah/majik-pades/cms` | CMS structures, encoding, attributes, and PAdES validation. |
| `@majikah/majik-pades/pdf` | PDF backend contracts, snapshots, limits, and ByteRange helpers. |
| `@majikah/majik-pades/adapters/libpdf-core` | LibPDF adapter. |
| `@majikah/majik-pades/hybrid-profile` | Two-signature hybrid profile identifiers and constants. |

## CLI availability

The package does not currently expose a `bin` executable or a command-line interface. To use the API from a terminal, write a Node.js ESM script and run it with `node your-script.mjs`. See [CLI_README.md](CLI_README.md).
