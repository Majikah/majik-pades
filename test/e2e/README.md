# MajikPAdES real-PDF E2E and interoperability tests

This suite exercises the real package facade, Majik Key lifecycle, PKCS#10 enrollment,
OpenSSL certificate issuance, LibPDF incremental signing, and independent PDF
signature validation. It is intentionally separate from the fast unit/integration
suite and does not add a CI workflow.

## Prerequisites

- Node.js 22.12.0 or later and the repository's installed npm dependencies.
- OpenSSL with Ed25519 support available as `openssl` on PATH, or set
  `PADES_OPENSSL_BIN` to its executable path. OpenSSL 3.5+ also enables the optional
  real ML-DSA-65 certificate and two-revision hybrid E2E case.
- For independent pyHanko interoperability, Python 3.10+ with the pinned
  requirements installed:
  
  ```powershell
  python -m venv .venv
  .\.venv\Scripts\python.exe -m pip install -r test/e2e/interop/requirements.txt
  $env:PADES_PYHANKO_PYTHON = (Resolve-Path .\.venv\Scripts\python.exe).Path
  ```

  On POSIX systems, use `.venv/bin/python` in the corresponding commands.

The local CA uses an isolated temporary OpenSSL configuration by default, so an invalid
machine-wide `OPENSSL_CONF` value does not break the E2E run. When a custom OpenSSL
provider configuration is required, set `PADES_OPENSSL_CONF` to its path before running
the tests (for example, `$env:PADES_OPENSSL_CONF = "C:\OpenSSL\ssl\openssl.cnf"`
in PowerShell). The selected configuration is applied only to the E2E CA subprocesses.

## Commands

Run the internal real-PDF lifecycle and adversarial cases:

```powershell
npm run test:e2e
```

Run the same lifecycle plus bidirectional pyHanko interoperability:

```powershell
npm run test:e2e:interop
```

The independent test validates MajikPAdES-created PDFs with pyHanko, creates a
separate pyHanko-signed PAdES-B-B PDF using another Ed25519 identity, then verifies
that third-party-created PDF with MajikPAdES. The test CA root is passed explicitly
to both validators. No system trust store or network retrieval is used by pyHanko.

To add a DSS comparison, start a local DSS REST service configured for the desired
validation policy and set the full endpoint:

```powershell
$env:PADES_DSS_VALIDATION_URL = "http://localhost:8080/services/rest/validation/validateSignature"
npm run test:e2e
```

DSS receives the signed PDF only when this variable is set. It is never sent to a
public demo implicitly. By default, the REST helper permits loopback hosts only. To
explicitly authorize a remote DSS service, set `PADES_DSS_ALLOW_REMOTE=1`; use this
only with a validation endpoint you control. The DSS assertion checks document/signature
integrity and cryptographic signature validity separately from its certificate-path conclusion.
The E2E root is created at runtime; configure that root in the local DSS instance
if you also want the DSS trust-path result to be trusted. The ephemeral root is not
a production trust anchor.

## Fixture version

The committed `test/fixtures/sample.pdf` is PDF 1.4. The current MajikPAdES signing
backend supports PDF 1.7 and PDF 2.0. Tests therefore create a byte-for-byte copy
that changes only the first eight-byte header from `%PDF-1.4` to `%PDF-1.7`.
The PDF 1.4 object/body bytes and the committed fixture are not rewritten.

## Local CA lifecycle

A fresh Ed25519 root CA is created in a private temporary directory for each E2E
run. MajikPAdES creates the DER PKCS#10 CSR. OpenSSL validates its proof of
possession, issues the end-entity certificate, and verifies the certificate path.
All private test CA files are deleted when the suite finishes, including on
initialization failure. These credentials are strictly test-only.

## Coverage

The suite includes:

- Fresh Majik Key generation, DER PKCS#10 proof-of-possession CSR, CA-issued DER
  certificate, certificate/key binding, real PDF signing, and internal verification.
- A second CA-issued ML-DSA-65 certificate and the real two-revision Ed25519 +
  ML-DSA-65 hybrid PAdES lifecycle whenever the configured OpenSSL exposes ML-DSA-65.
  On older OpenSSL builds, only this optional hybrid case is skipped.
- Independent PDF integrity, CMS signature validity, certificate path, and profile
  conformance checks; embedded certificates are not implicitly trusted.
- The aggregate `overall` field reflects PDF integrity, CMS cryptographic validity,
  and PAdES profile conformance; certificate path and revocation remain separate
  reported dimensions. A valid signature with an untrusted or indeterminate chain
  can therefore have `overall: valid` while `certificatePath` is not valid.
- Malformed signature Contents, invalid ByteRange declarations, and truncated PDFs
  are rejected by the strict PDF/CMS parsing boundary rather than treated as
  well-formed signatures with a status report.
- Missing verification provider, CSR signature and subject tampering, malformed
  certificate DER, structurally readable certificates with a tampered issuer signature,
  foreign-key certificates, CA certificate used as signer, missing signing KeyUsage,
  algorithm/certificate mismatch, wrong CA, expired certificates, and signed-PDF truncation.
- Signed ByteRange mutation, CMS Contents mutation, ByteRange declaration mutation,
  duplicate field reuse, sequential signatures, and locked-account ordering.
- Optional bidirectional pyHanko verification/signing and optional local DSS
  cryptographic comparison.

This is a targeted lifecycle/security corpus, not an exhaustive proof against every
possible PDF parser exploit. Additional parser fuzzing, an approved parser-isolation
strategy, PKI/revocation evidence, and exact-ETSI-edition conformance evidence remain
separate release gates until the corresponding results are recorded.
