# Security Policy

## Supported versions

Security fixes are targeted at the latest maintained release of `@majikah/majik-pades`. Until a stable package release is published, the repository's default branch is the development target; do not assume older tags receive fixes.

## Reporting a vulnerability

Please do not publish exploit details or unpatched vulnerability reports in public issues or pull requests.

Use the repository's GitHub **Security** tab and its **Report a vulnerability** workflow when private vulnerability reporting is enabled. Include the affected commit/tag, relevant environment and dependency versions, impact, and a minimal reproduction. Avoid attaching private keys, real signing credentials, or confidential PDF documents.

If private reporting is not enabled for this repository, contact a repository or organization maintainer privately and ask for a secure reporting channel before sending technical details.

## Security boundaries and limitations

MajikPAdES treats PDF, CMS, ASN.1, X.509, timestamp, provider-option, and utility inputs as untrusted and applies package-owned resource ceilings at the relevant boundaries. Caller-configured PDF/ASN.1 limits may be narrowed but not raised above package maxima.

The current LibPDF public API does not expose pre-allocation parser-memory, decoded-stream allocation, or decompression-ratio quotas. Input byte caps and post-parse object/page bounds do not establish complete protection against every decompression/allocation bomb. Do not rely on this library as a sandbox for hostile PDF parsing.

Embedded certificates are not trust anchors. Callers must configure trust providers and explicit trust anchors. A cryptographically valid signature is not by itself proof of certificate trust, signer authorization, timestamp validity, or PAdES profile conformance.

See `docs/architecture/phase-8-security-release-status.md` for implementation status, hard ceilings, residual risks, and release-validation gates.