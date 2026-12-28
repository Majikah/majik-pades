## Summary

<!-- Describe the change and its user-visible or architectural impact. -->

## Change type

- [ ] Documentation / developer experience
- [ ] Public API / package behavior
- [ ] PDF parsing or incremental writing
- [ ] CMS / ASN.1
- [ ] PAdES profile / standards policy
- [ ] Cryptographic provider / algorithm
- [ ] Certificate / trust / revocation
- [ ] Timestamp / DSS
- [ ] Security hardening
- [ ] Tests / conformance / interoperability
- [ ] Build / packaging

## Standards and compatibility impact

- Applicable standards and published editions:
- PAdES profile(s):
- PDF version(s):
- Signature / digest algorithm identifiers and parameters:
- New or changed OIDs:
- Does the change preserve one CMS SignerInfo per PAdES PDF signature?

<!-- Distinguish implementation evidence from standards and interoperability claims. -->

## Security and trust review

- [ ] Untrusted inputs and resource limits reviewed.
- [ ] Private-key custody and lifecycle behavior reviewed.
- [ ] Certificate trust anchors and validation policy remain explicit.
- [ ] Revocation and timestamp states remain distinct from cryptographic validity.
- [ ] Unsupported and indeterminate states fail closed.
- [ ] Residual risks and limitations are documented.

## PDF revision and signature safety

- [ ] Previously signed PDF revisions remain byte-preserved.
- [ ] ByteRange and Contents handling are validated.
- [ ] Incremental-update behavior is tested.
- [ ] Signature-field and document-permission behavior is considered.

## Interoperability evidence

<!-- When relevant, record exact validator/product version, OS, PDF version,
profile, algorithm/OID/parameters, test direction, trust setup, and result. -->

## Tests and verification

Commands actually run and their results:

- [ ] `npm run typecheck`
- [ ] `npm test`
- [ ] `npm run build`
- [ ] `npm run check`
- [ ] `npm run package:smoke`
- [ ] Relevant E2E / independent-validator tests

Do not mark a command as passing unless it was run successfully.

## Documentation

- [ ] README updated when user-facing behavior changes.
- [ ] API Reference and JSDoc updated when public contracts change.
- [ ] Installation Guide updated when integration steps change.
- [ ] Architecture or Security documentation updated when design or risk changes.
- [ ] Migration guidance added for breaking changes.

## Reviewer focus

<!-- Identify the most important design, standards, or security decision reviewers should scrutinize. -->
