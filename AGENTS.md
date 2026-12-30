# AGENTS.md

Repository instructions for contributors and automated coding agents.

## Before changing code

Read:

- [README.md](README.md) for the package's purpose and supported workflows.
- [API_REFERENCE.md](API_REFERENCE.md) for public API contracts.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for protocol, standards, cryptographic, and PDF boundaries.
- [SECURITY.md](SECURITY.md) before changing parsing, signing, verification, trust, or network code.
- [docs/MAJIKX509_INTEGRATION.md](docs/MAJIKX509_INTEGRATION.md) before changing certificate parsing, PKIX validation, or MajikX509 adapters.
- [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md) before preparing package publication.

Do not rely on historical implementation plans or infer support from a type name alone. Confirm behavior in source and tests.

## Standards and cryptographic boundaries

- Produce ordinary PDF signatures using the PDF signature dictionary, CMS/CAdES SignedData, and PAdES rules. Do not create a proprietary PDF signature format.
- Use public APIs from `@majikah/majik-key`, `@majikah/majik-signature`, and `@majikah/majik-x509`. Do not import their internal source paths.
- Majik Key owns key identity, key lifecycle, and private-key custody. Majik Signature owns low-level signing and verification handlers. MajikX509 owns X.509, PKIX, DER/PEM, and PKCS #10. MajikPAdES owns PDF/CMS integration and PAdES policy; its adapters must consume MajikX509 public APIs rather than duplicate certificate parsing or path validation.
- Do not use Majik Signature's high-level native signing operation or MJKSIG envelope as the PAdES signing payload.
- Each PDF signature must contain exactly one CMS `SignerInfo`. A two-signature orchestration and an algorithm-level composite are different constructions.
- Derive algorithm eligibility from the Majik Key registry, Majik Signature handlers, the CMS/X.509 mapping, certificate/key matching, and the applicable ETSI policy. Do not create a duplicate supported-algorithm list.
- Unknown algorithms, malformed inputs, mismatched certificates, unsupported parameters, and uncertain profile requirements must fail closed. Do not silently downgrade.

## PDF, certificate, and trust rules

- Preserve previously signed PDF bytes. Use incremental updates for signing, DSS augmentation, and document timestamps.
- Validate ByteRange coverage and CMS Contents independently.
- An embedded certificate is not a trust anchor. Trust anchors and validation policy must be supplied explicitly.
- Keep cryptographic validity, certificate path, revocation, timestamp validity, PAdES conformance, and post-signature modification status separate.
- Unknown revocation status must never be reported as good.
- Treat PDFs, CMS, ASN.1, X.509, timestamp responses, provider options, and utility inputs as untrusted.
- Keep package-owned input, byte, collection, parser, and transport limits. Caller options may narrow a ceiling but must not raise it.
- Do not claim complete parser isolation or decompression-bomb protection from input-byte limits and post-parse checks alone.

## TypeScript and code quality

- Use TypeScript, ESM, strict compiler settings, and explicit `.js` suffixes for relative imports.
- Do not introduce explicit or inferred `any`. Use `unknown` at untrusted boundaries and validate before narrowing.
- Keep public API declarations fully typed.
- Add JSDoc to every public class, type, interface, enum, constructor, and public method. Document parameters, return values, thrown errors, side effects, and security constraints where relevant.
- Keep shared domain behavior in its canonical `src/core` module. Utility exports should delegate to that implementation rather than duplicate it.
- Keep protocol-version-specific behavior under `src/protocol/vN`.
- Add adversarial tests for parsing and signing boundaries, not only successful round trips.
- Avoid public exports of internal implementation details.

## Repository layout

- `src/index.ts`: explicit public package exports.
- `src/majik-pades.ts`: public protocol-versioned facade.
- `src/protocol/`: versioned protocol handlers and contracts.
- `src/core/`: PDF, CMS, ASN.1, PAdES, certificate, cryptographic policy, timestamp, security, and utility logic.
- `src/adapters/`: third-party PDF and Majik ecosystem adapters.
- `test/`: unit, integration, package, security, and end-to-end tests.
- `scripts/`: package-smoke, type-safety, and interoperability helpers.

## Verification

Run from a clean install before submitting:

```bash
npm ci
npm run check
npm run package:smoke
```

For changes affecting real PDFs, certificates, timestamps, or validator interoperability, also run the relevant E2E tests described in [test/e2e/README.md](test/e2e/README.md).

Do not add CI workflows unless the repository owner explicitly requests them. Report any command that could not be run; never describe unexecuted checks as passing.

## Documentation changes

Keep the README short and task-oriented. Update [API_REFERENCE.md](API_REFERENCE.md) when public exports or contracts change, [INSTALLATION_GUIDE.md](INSTALLATION_GUIDE.md) when integration steps change, [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) when design boundaries or standards policy change, [docs/MAJIKX509_INTEGRATION.md](docs/MAJIKX509_INTEGRATION.md) when X.509/PKIX adapter behavior changes, and [SECURITY.md](SECURITY.md) when the threat model or reporting process changes. Keep [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md) aligned with the actual package and verification scripts.
