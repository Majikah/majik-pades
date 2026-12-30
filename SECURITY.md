# Security Policy

## Reporting a vulnerability

Please do not publish exploit details, proof-of-concept files, or unpatched vulnerability reports in public issues or pull requests.

Use the repository's GitHub **Security** tab and its **Report a vulnerability** workflow when private vulnerability reporting is enabled. Include the affected commit or package version, relevant runtime and dependency versions, impact, and a minimal reproduction. Do not attach recovery phrases, private keys, signing credentials, confidential PDFs, or customer data.

If private reporting is not enabled, contact a repository or organization maintainer privately and request a secure reporting channel before sending technical details.

## Supported versions

No formal version-support matrix or maintenance window has been published. Until one is adopted, do not assume that older package versions or Git tags receive security fixes. Prefer the latest published release and review repository security advisories before upgrading.

## Security model

MajikPAdES processes untrusted PDF, CMS, ASN.1, X.509, timestamp, provider-option, and file inputs. It applies package-owned resource ceilings and validates security-sensitive records before using them. Caller-configured limits may narrow package maxima but must not raise them.

Private-key custody remains in Majik Key. MajikPAdES requests scoped signing operations through Majik Signature and does not intentionally export or retain raw private-key bytes.

Trust decisions are explicit:

- An embedded certificate is evidence, not a trust anchor.
- The application must provide trust anchors and a certificate-path validation policy when trusted identity is required.
- Certificate-path status, revocation status, timestamp status, cryptographic validity, PDF integrity, profile conformance, and document modifications are reported separately.
- Unknown or indeterminate revocation status is not equivalent to good.
- A valid cryptographic signature does not, by itself, establish signer identity, authorization, or legal effect.

## Known limitations

The current LibPDF public API used by the adapter does not expose pre-allocation parser-memory, decoded-stream allocation, or decompression-ratio quotas. The PDF input-byte ceiling and post-parse object/page checks reduce exposure, but they do not prove complete protection against every parser allocation or decompression bomb.

The project requires additional parser fuzzing or an approved isolation strategy, real-document and PKI validation, timestamp/revocation evidence, and independent PAdES validator results before making broad conformance or interoperability claims. Do not use the library as a sandbox for hostile PDF parsing.

See [Architecture](docs/ARCHITECTURE.md) for the PDF engine boundary, resource limits, algorithm rules, and standards baseline. The real-PDF test harness is described in [test/e2e/README.md](test/e2e/README.md).

## Safe handling

- Keep recovery phrases and passphrases outside source control.
- Never commit signing keys, production certificates with private material, or customer documents.
- Use test-only credentials and temporary directories for automated tests.
- Review dependency updates and their PDF parsing, ASN.1, cryptographic, and transport impact.
