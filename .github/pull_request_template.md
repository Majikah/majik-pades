## Summary

<!-- Describe the change and its user-visible or architectural impact. -->

## Change type

- [ ] Architecture / documentation
- [ ] Protocol or public API
- [ ] PDF parsing or incremental writing
- [ ] CMS / ASN.1
- [ ] PAdES profile
- [ ] Cryptographic provider / algorithm
- [ ] Certificate / trust / revocation
- [ ] Timestamp / DSS
- [ ] Security hardening
- [ ] Tests / conformance vectors
- [ ] Build / packaging

## Standards impact

- Applicable standards and editions:
- PAdES profile(s):
- PDF version(s):
- CMS / certificate / timestamp algorithm identifiers:
- New or changed OIDs and parameters:
- Does the change preserve one SignerInfo per PAdES PDF signature? Explain.

## Majik integration

- [ ] Uses public Majik Signature exports only.
- [ ] Does not use the native Majik canonical payload as a PAdES signing input.
- [ ] Uses Majik Key public registry as the authoritative KeyId/algorithm capability source.
- [ ] Resolves capability through Majik Key ∩ Majik Signature handler registry ∩ CMS/X.509 mapping ∩ certificate match ∩ ETSI policy.
- [ ] Does not maintain a duplicated MajikPAdES supported-algorithm list.
- [ ] Experimental algorithms require explicit opt-in and still pass every standards gate.
- [ ] Uses Majik Key for key custody where applicable.
- [ ] Does not cache or persist raw private-key bytes.
- [ ] Composite key material is dedicated and not reused as standalone component keys.
- [ ] Unsupported algorithms fail closed.
- [ ] PAdES profile conformance is distinct from algorithm eligibility.
- [ ] Shared profile rules are evaluated by the canonical conformance engine.

## PDF revision and signature safety

- [ ] Existing signed revisions are preserved.
- [ ] ByteRange covers the intended full revision except Contents.
- [ ] No gaps, overlap, or unmapped bytes are accepted.
- [ ] Incremental-update behavior is tested.
- [ ] DocMDP / FieldMDP and field-lock behavior is considered.
- [ ] Placeholder overflow is handled before signing; signatures are never truncated.

## Platform interoperability

- [ ] Tested Majik-created PDFs in Adobe Acrobat/Reader where applicable.
- [ ] Tested Majik-created PDFs in LibreOffice where applicable.
- [ ] Tested against the independent ETSI-focused reference validator where applicable.
- [ ] Tested platform-created signatures with MajikPAdES where applicable.
- [ ] Recorded exact application version/build, OS, PDF version, profile, algorithm OID/parameters, and direction.
- [ ] Tested incremental updates and sequential-signature preservation where applicable.
- [ ] Did not infer algorithm support from PAdES SubFilter recognition.

Results / evidence:

## Verification and trust

- [ ] Cryptographic validity is reported separately from certificate trust.
- [ ] Embedded certificates are not treated as implicit trust anchors.
- [ ] Revocation and timestamp evidence are validated under explicit policy.
- [ ] Unsupported / indeterminate states are represented explicitly.
- [ ] Post-signature modifications are reported.

## Tests and verification

- [ ] Unit tests
- [ ] Integration tests
- [ ] Negative / malformed-input tests
- [ ] Security tests
- [ ] Standards test vectors
- [ ] Independent validator testing
- [ ] Interoperability matrix updated
- [ ] Platform interoperability strategy and product/version matrix updated
- [ ] Pure utility changes delegate to canonical `src/core` modules and do not duplicate domain logic.
- [ ] Utility functions introduce no filesystem/network/key-store side effects.
- [ ] `./profiles` and `./utils` subpath exports are tested when package scaffolding exists.

Commands and results:

- [ ] npm run typecheck
- [ ] npm test
- [ ] npm run build
- [ ] npm run lint (when available)

Independent validator evidence (name, exact version, environment, profile, algorithm, result):

## Security review

<!-- Threats, input limits, key handling, cryptographic policy, parser behavior, and residual risks. -->

## Documentation

- [ ] README / JSDoc updated.
- [ ] MASTERPLAN.md updated if architecture changes.
- [ ] ROADMAP.md and CHECKLIST.md updated.
- [ ] Standards references and interoperability matrix updated.
- [ ] Breaking changes and migration notes documented.

## Reviewer focus

<!-- Identify the most important design or security decision reviewers should scrutinize. -->
