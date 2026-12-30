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

The repository does not currently define a CI workflow. Run the relevant checks locally and include their actual outcomes in your pull request.

## Pre-release verification

Before publishing a package release, maintainers should verify the exact source tree and packed artifact from a clean checkout:

1. Install the lockfile-defined dependency graph with `npm ci`.
2. Run `npm run check` for the type-safety policy, TypeScript checks, test suite, and build.
3. Run `npm run package:smoke` to exercise the built package exports and package surface.
4. Run `npm run test:e2e` for the real-PDF, certificate-enrollment, and signing lifecycle.
5. Run `npm run test:e2e:interop` when making an independent pyHanko interoperability claim, and record the exact Python, pyHanko, OpenSSL, OS, PDF, algorithm, trust, and result details.
6. Review the package manifest, lockfile, public exports, Node.js engine requirement, and the contents of the packed artifact before publishing.

Do not infer that an external interoperability or standards-conformance gate passed because unit tests or the package smoke test passed. Record any skipped or environment-dependent cases explicitly. Release version fields in `package.json` and `package-lock.json` are maintainer-controlled release metadata and should be changed deliberately as part of the release operation, not as a side effect of documentation work.

The repository does not currently define a CI workflow. These checks must be run and their actual outcomes recorded by the release maintainer.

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

Do not assume that a contribution is licensed under a particular license based on another Majik repository. Confirm the license terms displayed by this repository before contributing material that you do not own.
