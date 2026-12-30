# Pre-release checklist

**Target:** 0.2.0 pre-release. This guide records release gates; it does not publish the package or change version fields.

## Package metadata

- [ ] Manually set the chosen SemVer pre-release version in both `package.json` and the root `package-lock.json` record when the release version is approved. This documentation change leaves both values unchanged.
- [ ] Confirm package name, version, dependencies, Node.js engine, Apache-2.0 metadata, and the checked-in `LICENSE`.
- [ ] Review the dependency ranges and resolved lockfile versions for LibPDF, Majik Key, Majik Signature, and MajikX509.
- [ ] Confirm the public exports, package subpaths, and JSDoc match the built declarations.

## Clean-checkout verification

Run with the declared Node.js engine:

```bash
npm ci
npm run check
npm run package:smoke
npm run test:e2e
```

For bidirectional pyHanko testing, install the pinned Python requirements from [test/e2e/README.md](test/e2e/README.md), then run:

```bash
npm run test:e2e:interop
```

Inspect the package contents:

```bash
npm pack --dry-run
```

Record the Node.js/npm versions, operating system, exact commands, and actual outcomes. Do not report a command as passing unless it completed successfully. The repository currently has no GitHub Actions workflow, so a maintainer must run and record these checks unless CI is added in a separate reviewed change.

## Standards and interoperability

- [ ] Recheck the official standards editions and applicable policy before release. The architecture reference currently records ETSI EN 319 142-1 V1.3.1 (2026-11) and ETSI TS 119 312 V2.2.1 (2026-12).
- [ ] Confirm algorithm mappings, certificate identifiers, KeyUsage, and profile policy against the exact editions adopted by the implementation.
- [ ] Run and record the bidirectional independent-validator tests. A test script is not evidence that the test passed.
- [ ] Record the validator and exact version, OS, PDF version, profile, algorithms/OIDs, test direction, trust configuration, and result.
- [ ] Treat Adobe Acrobat/Reader, LibreOffice, external CA interoperability, TSA behavior, and production PKI as unverified unless exact results are recorded.
- [ ] Do not describe an internal round trip as independent PAdES conformance evidence.

## Security and residual risk

- [ ] Review [SECURITY.md](SECURITY.md) and dependency advisories.
- [ ] Review [Architecture](docs/ARCHITECTURE.md): the current LibPDF public API does not expose pre-allocation parser-memory, decoded-stream allocation, or decompression-ratio quotas.
- [ ] Define and test process/worker isolation for hostile PDFs where required. Input-byte limits and post-parse checks do not replace parser isolation.
- [ ] Record parser fuzzing or other adversarial evidence beyond the targeted committed test corpus.
- [ ] Test the certificate-path, revocation-evidence, and TSA configurations intended for release.
- [ ] Confirm fixtures and package contents contain no secrets, private keys, customer PDFs, or files without redistribution rights.

## Publication

- [ ] Review and merge the release-preparation changes.
- [ ] After the version is selected, update both version fields manually and repeat clean-checkout verification.
- [ ] Inspect `npm pack --dry-run` for built output, metadata, README, LICENSE, and absence of development-only files or secrets.
- [ ] Publish the scoped package with an explicit pre-release dist-tag, for example `npm publish --access public --tag next`.
- [ ] Verify the published version and dist-tag with `npm view @majikah/majik-pades versions dist-tags`.
- [ ] Install the published pre-release in a clean consumer project and repeat the package smoke check.
- [ ] Write release notes that distinguish implemented APIs from independently verified interoperability and conformance.

Do not publish while required checks are failing or when the published artifact differs from the reviewed source and lockfile.
