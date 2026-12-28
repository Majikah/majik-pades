# MajikPAdES Stage 1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox syntax for tracking.

**Goal:** Establish the buildable MajikPAdES TypeScript package, protocol-versioned public facade, provider boundaries, Majik Key / Majik Signature adapters, registry-derived algorithm capabilities, and initial immutable PAdES profile exports.

**Architecture:** The public facade delegates to a versioned protocol handler. Protocol code consumes provider contracts; adapters reuse public Majik Key and Majik Signature APIs. Runtime algorithm capabilities are derived from the Majik Key registry, Majik Signature handler registry, standards mappings, certificate/key matching, and ETSI policy. PDF and ASN.1 implementations remain behind internal adapters until dependency spikes pass.

**Tech Stack:** TypeScript, ESM, Node.js 22.12.0+, Vitest, @majikah/majik-key 1.4.x, and @majikah/majik-signature 2.3.x. Exact patch versions are pinned when the package is scaffolded.

**Spec:** [Architecture design](../specs/2026-12-28-majik-pades-design.md), [profiles and utilities addendum](../specs/2026-12-28-majik-pades-profiles-and-utils-design.md), [profile policy](../../architecture/profile-model-and-algorithm-policy.md), and [core utilities architecture](../../architecture/core-utils.md).

## Global Constraints

- Package name: @majikah/majik-pades; ESM; Node.js 22.12.0 or later.
- Use strict TypeScript, explicit .js import suffixes in ESM source, declaration output, and JSDoc for all public exports.
- Strong typing is mandatory across src/ and test/: prohibit explicit any and inferred/implicit any; keep strict true and noImplicitAny true.
- Type inference is permitted only when it resolves to a specific non-any type. Use unknown plus validation/narrowing for untrusted values.
- Type every public parameter/result and callback boundary explicitly or through a declared method contract. Reuse types such as SignatureProvider["sign"] for wrapper functions.
- Enforce the policy with npm run type-safety (TypeScript compiler-API scan) and typecheck both src/ and test/ via tsconfig.typecheck.json; npm run check runs these before tests/build.

- Majik Key and Majik Signature are peer dependencies and development dependencies for integration tests; use public package exports only.
- Majik Key owns permanent KeyIds, key custody, and algorithm lifecycle metadata; Majik Signature owns signing and verification handlers.
- Never duplicate Majik Key's supported-algorithm list, reimplement Majik Signature primitives, cache private-key bytes, or silently fall back.
- A signing capability requires the Majik Key registry ∩ Majik Signature handler registry ∩ CMS/X.509 mapping ∩ certificate/key match ∩ ETSI TS 119 312 V2.2.1 policy.
- Stable Majik Key algorithms are production candidates by default. Experimental algorithms require explicit opt-in and still pass every standards gate. Reserved, unsupported, unimplemented, KEM, key-agreement, and unmapped identifiers fail closed.
- Initial PAdES profile baseline: ETSI EN 319 142-1 V1.3.1 (2026-11); cryptographic-suite policy baseline: ETSI TS 119 312 V2.2.1 (2026-12).
- Expose ETSI document-conformance profiles separately from algorithm presets. Use one canonical immutable profile descriptor set and one profile registry.
- Use ETSI.CAdES.detached; do not use Majik's native canonical payload, native envelope, custom PDF trailer, proprietary SubFilter, or private OID.
- Each PAdES PDF signature has exactly one CMS SignerInfo. Multiple people sign through separate PDF signatures and incremental revisions.
- Shared logic lives once under src/core; src/core/utils/index.ts composes or re-exports canonical domain functions.
- Core cryptographic/document modules use Uint8Array and injected providers. Do not couple core modules to Node filesystem or network APIs.
- Do not add CI workflows unless explicitly requested.
- This stage establishes contracts and adapters; it does not claim PDF signing, CMS encoding, baseline conformance, or platform interoperability has been implemented.

## Review Focus

1. A Majik Key identifier exists but is reserved, unsupported, unimplemented, or has no Majik Signature handler.
2. A primitive has a handler but lacks a valid CMS/X.509 AlgorithmIdentifier or is disallowed by ETSI TS 119 312 V2.2.1.
3. A signer certificate's SubjectPublicKeyInfo does not match the selected Majik Key public key.
4. A caller opts into an experimental algorithm, but the standards mapping, certificate profile, or provider operation is incomplete.
5. A protocol registry contains duplicate versions, a profile registry exposes mutable state, or package subpath exports point to missing or non-canonical modules.

---

### Task 1: Package scaffold and build/test toolchain

**Files**

- Create: package.json, tsconfig.json, tsconfig.typecheck.json, vitest.config.ts, .gitignore
- Create: src/index.ts, src/majik-pades.ts
- Create: test/package/root-exports.test.ts
- Create: scripts/package-smoke.mjs and scripts/type-safety-check.mjs

**Interfaces**

- Produces the ESM package root, TypeScript build, declaration output, and test commands consumed by later tasks.
- Package scripts: build, typecheck, type-safety, check, test, test:watch, and package:smoke.
- Peer dependencies: @majikah/majik-key (minimum public API 1.4.0) and @majikah/majik-signature (minimum public API 2.3.0); install compatible pinned versions as dev dependencies.

- [ ] Step 1: Write the failing package smoke test. Assert that the built root ESM module imports successfully and exports the MajikPAdES facade shell.
- [ ] Step 2: Create the package and TypeScript/Vitest test configuration, but do not create the production src files yet. Set type=module, engines.node >=22.12.0, src/index.ts build entry, dist output, strict checking, and declarations.
- [ ] Step 3: Run npm test -- --run test/package/root-exports.test.ts. Expected: FAIL because the package root facade module does not exist.
- [ ] Step 4: Create explicit root exports and a minimal MajikPAdES class shell. Protocol delegation and version/error exports are implemented in Task 4.
- [ ] Step 5: Run npm run typecheck, npm test, npm run build, and npm run package:smoke. Expected: PASS; root ESM imports and declarations resolve.
- [ ] Step 6: Commit the package scaffold.

### Task 2: Immutable baseline profile descriptors and profile subpath

**Files**

- Create: src/core/pades/profiles.ts and profile-registry.ts
- Defer: baseline-requirements.ts, profile-validator.ts, and attribute-builder.ts until PDF/CMS validation inputs are implemented in later stages
- Test: test/unit/pades/profiles.test.ts
- Modify: src/index.ts and package.json

**Interfaces**

- PAdESProfileId is the union of the four stable profile IDs: B-B, B-T, B-LT, and B-LTA.
- PAdESProfileDescriptor is { id: PAdESProfileId; name: string; standard: "ETSI EN 319 142-1"; standardEdition: "V1.3.1 (2026-11)"; level: PAdESProfileId; extends: PAdESProfileId | null; requirementSetId: string }.
- Each descriptor and nested standard metadata is immutable; B-T extends B-B, B-LT extends B-T, and B-LTA extends B-LT.
- PADES_PROFILES is a readonly tuple containing the four descriptors; PADES_PROFILE_REGISTRY is immutable and constructed from this tuple.
- getPAdESProfile(id: string) returns a descriptor or undefined; requirePAdESProfile(id: string) returns a descriptor or throws; listPAdESProfiles() returns a frozen snapshot.
- Export the ./profiles package subpath from dist/core/pades/profiles.js and dist/core/pades/profiles.d.ts. Add these targets to package.json in this task.

- [ ] Step 1: Write tests for the four profile IDs/edition, cumulative ordering, canonical registry lookup, unknown-ID rejection, and mutation protection for descriptors and returned list snapshots.
- [ ] Step 2: Run npm test -- --run test/unit/pades/profiles.test.ts. Expected: FAIL because profile modules do not exist.
- [ ] Step 3: Implement the four ETSI profile descriptors once in profiles.ts. Do not add algorithm IDs or cryptographic presets to these document-conformance descriptors.
- [ ] Step 4: Implement the registry as an immutable view over the canonical descriptors; do not maintain a second catalogue.
- [ ] Step 5: Keep complete baseline requirement evaluation, the profile validator, and attribute builder deferred until the PDF/CMS snapshot contracts exist; do not create placeholder validators.
- [ ] Step 6: Add ./profiles export and package-smoke coverage for ESM and declaration resolution.
- [ ] Step 7: Run targeted tests, typecheck, build, and package smoke. Expected: PASS.
- [ ] Step 8: Commit the profile foundation.

### Task 3: Provider contracts and Majik adapters

**Files**

- Create: src/core/crypto/signer-provider.ts and provider-registry.ts
- Create: src/core/certificate/types.ts, certificate-provider.ts, and trust-provider.ts
- Create: src/core/validation/types.ts
- Create: src/core/timestamp/types.ts and tsa-provider.ts
- Create: src/core/crypto/key-provider.ts
- Create: src/core/pdf/types.ts and pdf-backend.ts
- Create: src/core/asn1/types.ts and codec.ts
- Create: src/adapters/majik-signature/index.ts, signer-provider.ts, and algorithm-map.ts
- Create: src/adapters/majik-key/index.ts and key-provider.ts
- Test: test/integration/majik-signature/handler-adapter.test.ts
- Test: test/integration/majik-key/key-provider.test.ts and provider registry unit tests

**Interfaces**

- AlgorithmIdentifier is { oid: string; parameters?: Uint8Array }.
- SigningKeyReference is an opaque immutable reference { id: string; keyId: string }; it contains no private-key material.
- SignatureProvider exposes algorithm: AlgorithmIdentifier; sign(message: Uint8Array, keyReference: SigningKeyReference): Promise<Uint8Array>; verify(message: Uint8Array, signature: Uint8Array, publicKey: Uint8Array): Promise<boolean>.
- CertificateMetadata is { subject: string; issuer: string; serialNumber: Uint8Array; notBefore: Date; notAfter: Date; publicKeyAlgorithm: AlgorithmIdentifier; publicKey: Uint8Array; keyUsage: readonly string[] }.
- CertificateProvider exposes inspect(certificate: Uint8Array): Promise<CertificateMetadata> and matchesPublicKey(certificate: Uint8Array, publicKey: Uint8Array): Promise<boolean>; it does not issue certificates.
- TrustValidationInput is { certificate: Uint8Array; intermediates: readonly Uint8Array[]; trustAnchors: readonly Uint8Array[]; validationTime: Date; revocationEvidence?: readonly Uint8Array[] }.
- TrustValidationResult is { status: "valid" | "invalid" | "indeterminate" | "unsupported"; chain: readonly Uint8Array[]; diagnostics: readonly TrustDiagnostic[] }.
- VerificationStatus is valid | invalid | indeterminate | unsupported. PAdESDiagnostic is { code: string; severity: "info" | "warning" | "error"; message: string }; TrustDiagnostic is an alias of PAdESDiagnostic.
- TrustProvider exposes validate(input: TrustValidationInput): Promise<TrustValidationResult> against explicit caller trust inputs and policy; it does not discover implicit system roots.
- TimestampOptions is { policyOid?: string; nonce?: Uint8Array; timeoutMs: number } and TsaProvider exposes timestamp(messageImprint: Uint8Array, options: TimestampOptions): Promise<Uint8Array>; networking stays outside core.
- PdfSignatureSnapshot is { fieldName: string; subFilter: string; byteRange: readonly [number, number, number, number]; contents: Uint8Array; signerInfoCount: number; revision: number }.
- PdfDocumentSnapshot is { pdfVersion: string; byteLength: number; revisionCount: number; encrypted: boolean; signatures: readonly PdfSignatureSnapshot[]; fields: readonly PdfSignatureFieldOptions[] }.
- PdfSignatureFieldOptions is { name: string; page: number; rect: readonly [number, number, number, number]; reason?: string; location?: string; contactInfo?: string }.
- PreparedPdfSignature is { document: Uint8Array; byteRange: readonly [number, number, number, number]; contentsOffset: number; contentsCapacity: number; fieldName: string; revision: number }.
- PdfBackend exposes inspect(document: Uint8Array): Promise<PdfDocumentSnapshot>, prepareIncrementalSignature(document: Uint8Array, field: PdfSignatureFieldOptions, contentsCapacity: number): Promise<PreparedPdfSignature>, and embedSignature(prepared: PreparedPdfSignature, cmsSignedData: Uint8Array): Promise<Uint8Array>; PDF library types do not leak into core.
- Asn1Value is { tagClass: 0 | 1 | 2 | 3; tagNumber: number; constructed: boolean; value: Uint8Array | readonly Asn1Value[] }.
- Asn1Limits is { maxBytes: number; maxDepth: number; maxNodes: number; maxValueLength: number }.
- Asn1Codec exposes encodeDer(value: Asn1Value): Uint8Array, decodeDer(bytes: Uint8Array, limits: Asn1Limits): Asn1Value, and decodeBer(bytes: Uint8Array, limits: Asn1Limits): Asn1Value.
- KeyProvider exposes getPublicKey(reference: SigningKeyReference): Promise<Uint8Array> and withPrivateKey<T>(reference: SigningKeyReference, use: (privateKey: Uint8Array) => Promise<T>): Promise<T>; private bytes exist only inside the operation callback and are not returned or cached.
- MajikSignatureAdapter consumes only public SignatureHandler and SIGNATURE_HANDLER_REGISTRY exports.
- MajikKeyAdapter consumes only public MajikKey, KeyId, and KEY_ALGORITHMS exports.

- [ ] Step 1: Write tests for duplicate provider identifiers, missing provider errors, immutable registry snapshots, exact message-byte pass-through, callback-scoped private-key access, certificate/public-key matching, and injected providers.
- [ ] Step 2: Run targeted provider and adapter tests. Expected: FAIL because contracts/adapters do not exist.
- [ ] Step 3: Implement focused provider interfaces and registries. Do not implement PDF parsing, CMS encoding, TSA HTTP, a certificate authority, or a PKI.
- [ ] Step 4: Implement the Majik Signature adapter. Resolve public handlers and pass the exact caller-supplied bytes. Never invoke the high-level native payload-signing API.
- [ ] Step 5: Implement the Majik Key adapter. Implement getPublicKey and withPrivateKey using public key APIs; retrieve private bytes only after unlocked-state checks and pass them directly to the operation callback. Do not return, cache, or persist private material.
- [ ] Step 6: Run targeted unit/integration tests and typecheck. Expected: PASS.
- [ ] Step 7: Commit the provider and adapter contracts.

### Task 4: Protocol contracts, registry, and public facade

**Files**

- Create: src/protocol/protocol-handler.ts and src/protocol/protocol-registry.ts
- Create: src/protocol/v1/index.ts, handler.ts, types.ts, and constants.ts
- Create: src/core/errors.ts and src/core/constants.ts
- Modify: src/majik-pades.ts and src/index.ts
- Test: test/unit/protocol/protocol-registry.test.ts and test/unit/protocol/majik-pades-facade.test.ts

**Interfaces**

- PAdESSigner is { certificate: Uint8Array; provider: SignatureProvider; keyReference: SigningKeyReference }.
- PAdESSignOptions is { profile: PAdESProfileId; field?: PdfSignatureFieldOptions; allowExperimentalAlgorithms?: boolean }.
- PAdESSignResult is { document: Uint8Array; profile: PAdESProfileId; signatureFieldName: string }.
- PAdESVerifyOptions is { trustProvider?: TrustProvider; trustAnchors: readonly Uint8Array[]; validationTime: Date; allowExperimentalAlgorithms?: boolean }.
- PAdESVerificationReport is { signatureFieldName?: string; pdfIntegrity: VerificationStatus; cryptographicSignature: VerificationStatus; certificatePath: VerificationStatus; revocation: VerificationStatus; timestamp: VerificationStatus; profileId?: PAdESProfileId; profileEdition: string; profileConformance: VerificationStatus; documentModifications: VerificationStatus; overall: VerificationStatus; diagnostics: readonly PAdESDiagnostic[] }.
- PAdESProtocolHandler exposes version, sign(document: Uint8Array, signer: PAdESSigner, options: PAdESSignOptions): Promise<PAdESSignResult>, and verify(document: Uint8Array, options?: PAdESVerifyOptions): Promise<readonly PAdESVerificationReport[]>.
- ProtocolHandlerRegistry accepts a non-empty readonly handler list and exposes get(version: number), require(version: number), and list(): readonly PAdESProtocolHandler[].
- MajikPAdES exposes static readonly currentProtocolVersion = MAJIK_PADES_PROTOCOL_VERSION, sign(document: Uint8Array, signer: PAdESSigner, options: PAdESSignOptions): Promise<PAdESSignResult>, and verify(document: Uint8Array, options?: PAdESVerifyOptions): Promise<readonly PAdESVerificationReport[]>; methods delegate through the selected protocol handler.
- MajikPAdESV1 implements the V1 contract and is registered once. Not-yet-implemented operations return explicit errors; they must not produce mock or non-standard signatures.

- [ ] Step 1: Write tests for deterministic lookup/list order, duplicate-version rejection, unknown-version errors, immutable snapshots, facade delegation, and unsupported protocol selection.
- [ ] Step 2: Run npm test -- --run test/unit/protocol. Expected: FAIL because the registry and protocol contracts do not exist.
- [ ] Step 3: Implement the protocol handler contract and registry with private storage. Do not expose mutable Map instances or handler arrays.
- [ ] Step 4: Implement V1 constants, types, and handler shell. Keep protocol version separate from package SemVer, ETSI edition, and PDF version.
- [ ] Step 5: Implement facade delegation. Do not duplicate V1 signing/verification policy in the facade.
- [ ] Step 6: Run npm test -- --run test/unit/protocol, npm run typecheck, and npm test. Expected: PASS.
- [ ] Step 7: Commit the protocol foundation.

### Task 5: Registry-derived algorithm capability resolver

**Files**

- Create: src/core/crypto/algorithm-identifiers.ts, algorithm-registry.ts, digest-registry.ts, and capability-resolver.ts
- Modify: src/adapters/majik-signature/algorithm-map.ts
- Test: test/unit/crypto/algorithm-registry.test.ts and capability-resolver.test.ts

**Interfaces**

- AlgorithmIdentifierRegistry exposes resolveForKey(keyId: string): AlgorithmMapping | undefined and resolveByOid(oid: string): AlgorithmMapping | undefined; mappings contain signature OID, public-key OID, parameters, and digest requirements. It is not a supported-KeyId allowlist.
- AlgorithmPolicy is { etsiStandard: "ETSI TS 119 312"; etsiStandardEdition: "V2.2.1 (2026-12)"; padesStandard: "ETSI EN 319 142-1"; padesEdition: "V1.3.1 (2026-11)"; profile: PAdESProfileId; operation: "sign" | "verify"; allowExperimental: boolean }.
- AlgorithmMapping is { keyId: string; standard: string; signatureAlgorithm: AlgorithmIdentifier; subjectPublicKeyInfoAlgorithm: AlgorithmIdentifier; digestAlgorithms: readonly string[]; permittedProfiles: readonly PAdESProfileId[] }.
- SigningCapability is { keyId: string; standard: string; lifecycleStatus: "stable" | "experimental"; supportedOperations: readonly ("sign" | "verify")[]; signatureAlgorithm: AlgorithmIdentifier; subjectPublicKeyInfoAlgorithm: AlgorithmIdentifier; digestRequirements: readonly string[]; permittedProfiles: readonly PAdESProfileId[]; policyEdition: "V2.2.1 (2026-12)" }.
- CapabilityResolverDependencies is { keyAlgorithms: Readonly<Record<string, KeyAlgorithmDefinition>>; signatureHandlers: SignatureHandlerRegistry; algorithmIdentifiers: AlgorithmIdentifierRegistry; keyProvider: KeyProvider; certificateProvider: CertificateProvider }.
- CapabilityResolutionInput is { candidates: readonly { keyReference: SigningKeyReference; certificate: Uint8Array }[]; algorithmPolicy: AlgorithmPolicy }.
- createSigningCapabilityResolver(dependencies: CapabilityResolverDependencies) returns resolveSigningCapabilities(input: CapabilityResolutionInput): Promise<readonly SigningCapability[]>; resolution is asynchronous because it validates certificate/key binding through injected providers.
- `algorithmPolicy.allowExperimental` defaults to false; experimental capabilities are excluded unless callers explicitly opt in.

- [ ] Step 1: Write positive/negative tests for stable implemented entries, experimental opt-in, reserved, unsupported, unimplemented, non-signature KEM/key-agreement, missing handlers, metadata mismatch, missing OIDs, certificate/key mismatch, and ETSI-disallowed algorithms.
- [ ] Step 2: Run npm test -- --run test/unit/crypto/capability-resolver.test.ts. Expected: FAIL because the resolver does not exist.
- [ ] Step 3: Implement standards mapping registries for OIDs, parameters, digests, and certificate mappings required by the initial design. Do not copy Majik Key's key catalogue into a parallel local list.
- [ ] Step 4: Implement createSigningCapabilityResolver with injected Majik Key metadata, Majik Signature handler registry, AlgorithmIdentifier mappings, KeyProvider, and CertificateProvider. For each caller-supplied candidate, reject missing/inconsistent handler metadata, standards mapping, certificate/key match, or ETSI TS 119 312 V2.2.1 policy. Experimental candidates are included only when algorithmPolicy.allowExperimental is true. Never add a silent fallback.
- [ ] Step 5: Verify certificate public-key material matches the selected Majik Key material. A matching KeyId alone is insufficient.
- [ ] Step 6: Run all crypto registry tests and typecheck. Expected: PASS.
- [ ] Step 7: Commit the registry-derived resolver.

### Task 6: PDF and ASN.1 dependency-selection spikes

**Files**

- Create: test/spikes/pdf-backend/pdf-backend.spike.test.ts and test/spikes/pdf-backend/fixtures/README.md
- Create: test/spikes/asn1-codec/asn1-codec.spike.test.ts and test/spikes/asn1-codec/fixtures/README.md
- Reuse: src/core/pdf/pdf-backend.ts and src/core/asn1/codec.ts contracts from Task 3
- Create: docs/architecture/dependency-decisions.md
- Modify core PDF/ASN.1 contracts only if test evidence proves an interface change is required.

**Interfaces**

- PDF backend acceptance is measured through PdfBackend; candidate package types do not leak into that contract.
- ASN.1 codec acceptance is measured through runtime-neutral DER encoder and bounded BER decoder contracts.

- [ ] Step 1: Define maintained PDF and ASN.1 candidates and compare maintenance, license, runtime support, security history, type quality, API stability, and transitive dependencies.
- [ ] Step 2: Build PDF fixtures with an unsigned file, previously signed file, multiple incremental revisions, forms/annotations, DocMDP/FieldMDP, malformed xref/trailer data, encrypted input, and oversized objects. Record hashes of prior revisions.
- [ ] Step 3: Test true incremental update support, exact previous-revision byte preservation, ByteRange/Contents placeholder handling, bounded parsing, and explicit encryption behavior. Reject candidates that rewrite earlier signed revisions.
- [ ] Step 4: Build ASN.1 fixtures for canonical DER, CMS SignedData vectors, allowed BER forms, malformed lengths, excessive nesting, indefinite-length handling, invalid OIDs, truncation, and over-limit allocation.
- [ ] Step 5: Require deterministic canonical DER, strict rejection of non-canonical DER, bounded BER parsing, OID extensibility, vector compatibility, and Node runtime support. Measure browser support separately.
- [ ] Step 6: Record tested versions, licenses, fixtures/results, limitations, browser support, selection rationale, and rejected alternatives in dependency-decisions.md. If no candidate passes, keep the abstraction and record the blocker.
- [ ] Step 7: Commit the dependency decision evidence.

### Task 7: Utility barrel, package subpaths, documentation, and Stage 1 exit gate

**Files**

- Create: src/core/utils/index.ts, bytes.ts, base64.ts, stream.ts, and constructors.ts
- Modify: package.json and src/index.ts
- Modify: README.md and docs/architecture/interoperability-matrix.md
- Test: test/unit/utils/ and test/package/

**Interfaces**

- ./profiles resolves to dist/core/pades/profiles.js and dist/core/pades/profiles.d.ts.
- ./utils resolves to dist/core/utils/index.js and dist/core/utils/index.d.ts.
- Root and subpath exports resolve to the same canonical implementations.
- The initial utility layer contains only deterministic helpers whose domain owner exists. CMS payload builders, parsing, inspection, migrations, upgrade planning, and validation conveniences arrive with their canonical domain implementations.

- [ ] Step 1: Write purity, determinism, input non-mutation, stream-limit, and export-resolution tests.
- [ ] Step 2: Run npm test -- --run test/unit/utils test/package. Expected: FAIL because utility modules and subpath exports do not exist.
- [ ] Step 3: Implement byte, Base64, stream, and constructor helpers with explicit limits and no I/O, key access, or duplicated PDF/CMS parsing.
- [ ] Step 4: Add the exact ./utils export map; verify ./profiles and ./utils plus root exports re-export the same canonical implementations.
- [ ] Step 5: Add JSDoc for public APIs and document protocol selection, profile descriptors, capability resolution, experimental opt-in, utility purity, and unimplemented signing operations.
- [ ] Step 6: Run npm run typecheck, npm test, npm run build, and npm run package:smoke. Run npm run lint if the security-lint script exists. Expected: all applicable commands exit 0.
- [ ] Step 7: Update the implementation checklist and commit.

## Stage 1 Exit Criteria

Stage 1 is complete only when:

- The package builds as strict ESM for Node.js 22.12.0+ and exports declarations.
- Explicit and inferred any are rejected across src/ and test/; noImplicitAny remains enabled.
- The public facade delegates through an immutable protocol registry.
- The V1 protocol handler is registered and fails explicitly for not-yet-implemented operations.
- Majik Key and Majik Signature adapters use public exports only and do not retain raw private-key bytes.
- Capability resolution is derived from Majik registries and every standards/certificate gate, with experimental opt-in and fail-closed behavior.
- The four immutable PAdES profile descriptors and ./profiles subpath are exported.
- The pure initial ./utils subpath is exported from canonical src/core/utils/index.ts.
- PDF and ASN.1 dependencies are selected only from recorded spike evidence.
- Unit, integration, package-smoke, typecheck, and build checks pass.
- No PDF signing or PAdES conformance claim is made until the PDF/CMS and B-B milestones provide implementation and independent evidence.
