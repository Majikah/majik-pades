# Contributing

Thank you for helping improve MajikPAdES. Contributions should preserve standards-based PDF signing, explicit trust decisions, and the existing separation between Majik Key, Majik Signature, and PAdES responsibilities.

## Development requirements

- Node.js 22.12.0 or later.
- npm.
- Git.
- OpenSSL for the real-PDF E2E certificate lifecycle.
- Python 3.10+ only when running the optional pyHanko interoperability suite.

## Set up the repository

```bash
git clone https://github.com/Majikah/majik-pades.git
cd majik-pades
npm ci
```

## Run the checks

Run the complete repository check:

```bash
npm run check
```

This runs the type-safety check, TypeScript typecheck, Vitest suite, and build.

Check the published-package shape locally:

```bash
npm run package:smoke
```

Run the real-PDF lifecycle and adversarial tests:

```bash
npm run test:e2e
```

The optional independent pyHanko workflow is documented in [test/e2e/README.md](test/e2e/README.md):

```bash
npm run test:e2e:interop
```

The repository does not currently define a CI workflow. Run the relevant checks locally and include their actual outcomes in your pull request. Before preparing a package publication, follow the [0.2.0 pre-release checklist](RELEASE_CHECKLIST.md); it records the clean-checkout, package-artifact, standards, interoperability, and security gates.

## Code expectations

- Use TypeScript, ESM, strict typing, and explicit `.js` relative import suffixes.
- Do not add explicit or inferred `any`; validate `unknown` data before use.
- Add and maintain JSDoc for every public class, type, interface, enum, constructor, and method.
- Add unit tests for deterministic logic, integration tests for provider boundaries, and adversarial tests for untrusted inputs.
- Keep one canonical implementation for each domain rule. Do not add duplicate registries or parallel utility implementations.
- Preserve backward compatibility for existing protocol versions.
- Do not weaken resource ceilings, trust checks, profile validation, or certificate/key binding to make a test pass.
- Do not add CI workflows unless the repository owner requests them.

## Standards and security changes

Read [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [SECURITY.md](SECURITY.md) before changing PDF, CMS, ASN.1, X.509, timestamp, algorithm-policy, trust, or parser behavior.

A standards change must identify the exact published edition and explain its effect on encoding, algorithm eligibility, conformance, or validation. A standards citation is not proof that the corresponding behavior is implemented.

Never include real recovery phrases, passphrases, private keys, customer PDFs, or private certificate material in commits, tests, issues, or pull requests. Use generated test fixtures and temporary credentials.

## Pull requests

Use the [pull request template](.github/pull_request_template.md). Describe:

1. What changed and why.
2. The public API or package behavior affected.
3. Security and standards impact.
4. Tests and commands actually run.
5. Known limitations or follow-up work.

Keep changes focused and include documentation updates when public behavior changes.

## License

The project is licensed under the Apache License, Version 2.0; see [LICENSE](LICENSE). Before submitting work, ensure you have the right to contribute it under that license. Contributions submitted for inclusion are covered by the terms in Section 5 of the license unless a separate written agreement says otherwise.
