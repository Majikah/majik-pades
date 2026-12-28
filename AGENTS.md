# AGENTS.md

Engineering instructions for contributors and automated coding agents working in MajikPAdES.

## Project status and scope

- This repository is architecture-first. Do not claim an implementation exists until source code and conformance tests have been added.
- The product goal is standards-compliant PDF signing and validation, not a new proprietary PDF signature format.
- Read MASTERPLAN.md, ROADMAP.md, CHECKLIST.md, the approved design specifications under docs/superpowers/specs/, and the applicable implementation plan under docs/superpowers/plans/ before implementing a subsystem.
- Follow the applicable ETSI, ISO, and IETF references in docs/standards/references.md.

## Cryptographic boundaries

- Use public exports from @majikah/majik-signature; do not import its internal source paths.
- Use its low-level SignatureHandler, SIGNATURE_HANDLER_REGISTRY, and SignatureValidator APIs where appropriate.
- Do not use MajikSignature.sign(), MajikSignatureV2.sign(), Majik's canonical payload builders, native MJKSIG envelopes, or custom Majik PDF trailers to create a PAdES signature.
- The CMS signed-attributes input and PDF ByteRange digest are defined by the applicable CMS/PAdES standards. They are not interchangeable with Majik's native canonical payload.
- Use @majikah/majik-key for Majik key identity and key lifecycle. Never cache raw private-key bytes in long-lived provider objects.
- Do not copy, fork, or reimplement algorithms already provided by Majik Signature.
- Composite algorithms must be implemented as the standardized composite algorithm, not as an ad hoc concatenation of existing signatures.
- Never reuse standalone component key material in a standardized Composite ML-DSA keypair. Composite key lifecycle must be added to Majik Key and its handler to Majik Signature before PAdES enables it.
- Unknown algorithm identifiers, unsupported parameters, invalid certificates, unrecognized profile requirements, and malformed ASN.1 must fail closed. Never silently downgrade.

## Algorithm capability and profile rules

- Majik Key is the authoritative source for permanent KeyId values, algorithm purpose, implementation state, and stable/experimental/reserved/unsupported status. Use its public registry exports; do not create a MajikPAdES-owned KeyId namespace or copied supported-algorithm list.
- A signing algorithm is eligible only when Majik Key marks it as an implemented signature algorithm, Majik Signature supplies a matching registered low-level handler, a standards-defined CMS/X.509 mapping is implemented, the signer certificate matches the key, and the pinned ETSI TS 119 312 V2.2.1 (2026-12) / PAdES policy permits the exact algorithm and parameters. Re-check published editions before releases; drafts are not normative until published.
- Stable Majik Key algorithms are the default production candidates. Experimental algorithms require explicit opt-in and still must pass every standards, certificate, and handler gate. Reserved, unsupported, unimplemented, KEM, and key-agreement identifiers must fail closed.
- A KeyId appearing in Majik Key's namespace does not by itself mean that the identifier is usable for PAdES.
- PAdES profiles describe ETSI document-conformance levels, not key algorithm presets. The initial profiles are B-B, B-T, B-LT, and B-LTA for the pinned ETSI edition. Do not duplicate Majik Signature algorithm presets as PAdES profiles.
- Keep one canonical profile descriptor set and one conformance engine. Signing preflight, verification, inspection, and upgrade planning must delegate to that engine instead of duplicating profile rules.
- Preserve the one-SignerInfo-per-PDF-signature rule. A Majik Signature hybrid algorithm combination is not a standardized composite algorithm unless the dedicated Majik Key, Majik Signature, CMS/X.509, ETSI, and validator requirements are met.

## PAdES and PDF rules

- The primary PAdES signature SubFilter is ETSI.CAdES.detached.
- A PAdES signature is CMS/CAdES SignedData in the PDF signature dictionary's Contents entry, not an appended custom trailer.
- Respect the PDF ByteRange and the exact signed document revision. Do not rewrite bytes belonging to earlier signed revisions.
- Use incremental PDF updates for signing and later DSS or timestamp additions.
- A PAdES PDF signature contains exactly one CMS SignerInfo under ETSI EN 319 142-1 V1.3.1. Do not use multiple SignerInfo entries to simulate a multi-algorithm hybrid signature.
- Sequential signatures from multiple people are separate PDF signatures/revisions. They are not multiple algorithm components inside one signer.
- Hybrid cryptography may be represented by one recognized composite algorithm and one SignerInfo only when its certificate, CMS encoding, algorithm identifier, keys, and validator support are all available.
- Do not claim B-T, B-LT, or B-LTA from the presence of a timestamp or certificate list alone. Validate all profile requirements.

## Cross-platform interoperability

- Treat cross-platform compatibility as a release requirement, not an assumption from standards conformance alone.
- Use `docs/architecture/platform-interoperability.md` and keep the product/version/OS/profile/algorithm matrix updated.
- Test both directions: Majik-created PDFs in target applications, and application-created PDFs in MajikPAdES.
- Adobe Acrobat/Reader and LibreOffice are initial end-user targets; European Commission DSS 6.5.1 is an additional interoperability reference, not sole conformance evidence for ETSI EN 319 142-1 V1.3.1 because its published documentation currently cites V1.2.1.
- Require at least one independent validator or conformance suite for the exact ETSI edition being claimed. Record each validator's supported edition and policy.
- Distinguish PDF/CMS/SubFilter recognition from cryptographic-algorithm support and PAdES level support. Never generalize a platform result beyond the exact algorithm, profile, version, OS, and tested workflow.
- Never introduce an algorithm outside Majik Key to satisfy an application's preferences or silently downgrade to a different algorithm.

## Verification and trust

- Report PDF integrity, cryptographic signature validity, certificate/path status, revocation status, timestamp status, profile conformance, and post-signature modifications separately.
- An embedded certificate is evidence, not a trust anchor.
- A cryptographically valid signature with an untrusted or indeterminate certificate path must not be reported as fully trusted.
- Trust anchors and revocation policy must be explicit caller inputs or an injected trust provider. Do not trust system roots implicitly without documenting the policy.
- Preserve unknown and unsupported signature information in diagnostic reports; do not reinterpret it as valid.

## Code and package conventions

- TypeScript, ESM, explicit .js import suffixes in emitted-module source, strict typing, and JSDoc on public classes, types, interfaces, enums, and methods.
- Follow the public facade plus versioned handler pattern used by Majik Signature.
- Keep protocol-specific code in src/protocol/vN/; keep shared PDF, CMS, and validation primitives in src/core/.
- Public API exports are explicit through src/index.ts.
- Prefer focused modules with one responsibility. Avoid barrel exports that expose internal implementation details.
- Preserve backward compatibility for released protocol handlers. Never rewrite historical protocol behavior in place.
- Use Vitest. Add unit, integration, conformance-vector, and security tests for every new parsing or signing boundary.
- Tests must include malformed and adversarial input, not only successful round trips.
- Do not add CI workflows unless explicitly requested.

## Core utilities and DRY boundaries

- Shared domain logic belongs in its canonical module under `src/core`; utilities must delegate to or re-export it rather than reimplement it.
- `src/core/utils/index.ts` is the single public utility barrel. Keep utility functions deterministic, explicit-input, and non-mutating where practical.
- Pure utilities must not access files, networks, TSA/OCSP/CRL endpoints, key stores, private keys, ambient trust stores, or the ambient clock. Effectful orchestration belongs in services/providers.
- Utility migration may normalize configuration or unsigned request data; it must never rewrite historical signed PDF bytes. Upgrade utilities produce a plan; effectful augmentation remains in service APIs.
- `./profiles` targets `dist/core/pades/profiles` and `./utils` targets `dist/core/utils/index`; do not add alternative subpaths that duplicate these public entry points.

## Required verification before completion

Before claiming a task is complete, run and report the relevant commands, at minimum:

- npm run typecheck
- npm test
- npm run build
- npm run lint when the security-lint script exists

For standards work, include independent interoperability evidence in addition to internal tests. A self-generated signature verified only by the same implementation is not sufficient evidence of interoperability.

## Documentation

- Keep MASTERPLAN.md, ROADMAP.md, and CHECKLIST.md synchronized with implementation state.
- Mark unsupported or untested standards as such. Do not convert roadmap items into feature claims.
- Keep the interoperability matrix tied to named validator versions, algorithm identifiers, PDF versions, and PAdES profiles.
- Keep the platform interoperability matrix bidirectional, version-pinned, and explicit about the ETSI edition each validator implements.
- Keep PAdES profile requirements separate from algorithm eligibility. Algorithm support must be derived from Majik Key and Majik Signature public registries plus standards and certificate gates.
- Every PR must use the repository pull request template and describe security and standards impact.


## Mandatory strong-typing policy

- Never use explicit \`any\` in production code, tests, or public declarations.
- Never allow a declaration to infer \`any\`. Strict TypeScript with \`noImplicitAny: true\` is mandatory; do not weaken it to make code compile.
- Use concrete domain types, generics, discriminated unions, and typed interfaces. At untrusted boundaries use \`unknown\`, validate it, and narrow it before use.
- Public functions, class methods, provider contracts, and callback adapters must have explicit parameter and return contracts. For wrappers, reuse the contract's method type (for example, \`const sign: SignatureProvider["sign"] = provider.sign.bind(provider)\`) rather than creating an untyped inline callback.
- Type inference is acceptable only when it produces a specific, non-\`any\` type. Empty arrays, maps, sets, unresolved JSON, and callback arguments must not silently become \`any\`; provide generic arguments, annotations, or runtime narrowing.
- Never silence type errors with `as any`, `@ts-ignore`, or disabled compiler options. At untrusted runtime boundaries, accept `unknown` and validate before narrowing. Test doubles may use a narrowly scoped `as unknown as Contract` only when needed to model a dependency; the fake must implement every member used by the subject under test.
- \`npm run type-safety\` must reject explicit and inferred \`any\` in both \`src/\` and \`test/\`; \`npm run typecheck\` must typecheck both trees under strict compiler settings. \`npm run check\` runs these gates before tests and build.


## Phase 8 security hardening requirements

- Treat all PDF, CMS, ASN.1, X.509, timestamp, provider-option, and utility inputs as untrusted. Validate type, shape, numeric ranges, string lengths, collection counts, and aggregate byte budgets before parsing, copying, awaiting providers, or mutating a PDF.
- Enforce package-owned hard ceilings. Caller-supplied limits may narrow a package limit but must never raise it.
- Snapshot mutable caller-owned byte arrays and plain option records before asynchronous work. Reject accessors, unexpected properties, symbol keys, sparse arrays, and malformed records at security-sensitive boundaries. Catch descriptor/proxy inspection failures and convert them to controlled errors.
- Apply both byte budgets and item/chunk-count budgets. Repeated empty chunks and empty collection entries must not create unbounded CPU or allocation work.
- Bound CMS attributes, SignerInfo collections, X.509 inputs/extensions, certificate and revocation material, DSS data, PDF field metadata, timestamp options, and TSA request/response bodies.
- Enforce transport deadlines across the entire operation, including response-body reads. Do not rely solely on a third-party provider honouring AbortSignal.
- Freeze library-owned service, adapter, registry, protocol, and parser prototypes/constructors when runtime method replacement is not an extension point. Do not freeze caller-supplied providers or third-party library objects.
- Treat dependency injection as a trust boundary, not a sandbox. Snapshot/bind external provider methods where appropriate and validate their returned data.
- A PDF input byte cap and post-parse page/object checks do not prove resistance to every parser allocation or decompression bomb. Do not make that claim without pre-allocation quotas from the PDF engine or an approved isolation strategy.
- Add adversarial tests for malformed, oversized, sparse, accessor-backed, tampered, hanging, and failing inputs. Assert that invalid inputs fail before certificate work, private-key access, provider calls, or PDF mutation where that ordering is required.
- Do not mark Phase 8 or the library release-ready until `npm run check`, package smoke, parser fuzzing, real PDF/PKI/TSA evidence, and bidirectional independent-validator checks have been run and recorded.