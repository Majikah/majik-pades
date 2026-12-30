# Command-Line Usage

## Current CLI status

**MajikPAdES does not currently ship a command-line executable.**

The npm package does not define a `bin` entry, and commands such as `majik-pades sign` or `majik-pades verify` are not available. This page explains how to run the library from a terminal using a normal Node.js script.

Do not confuse the repository's development scripts (`npm run check`, `npm run test:e2e`, and `npm run package:smoke`) with a supported end-user CLI.

## Run a signing script

1. Install the library and Majik Key:

   ```bash
   npm install @majikah/majik-pades @majikah/majik-key
   ```

2. Save your integration code in an ESM file, for example `sign-pdf.mjs`. The [Installation Guide](INSTALLATION_GUIDE.md) includes a complete copy-ready signing example.

3. Run it with Node.js:

   ```bash
   node sign-pdf.mjs
   ```

4. Keep the key passphrase in an environment variable or secret manager. Do not add it to the script or commit it to source control.

## Run a verification script

Save a script that calls `MajikPAdES.verify()`, then run:

```bash
node verify-pdf.mjs
```

The returned reports distinguish PDF integrity, cryptographic validity, certificate-path trust, revocation, timestamp validation, PAdES profile conformance, and later document modifications. An `overall` value of `valid` does not mean the certificate path is trusted.

The script must also pass explicit `signatureProviders` matching the CMS algorithms being verified. MajikPAdES does not automatically enable every installed signature handler; without a matching provider, the cryptographic status is `unsupported`. See the [Installation Guide verification example](INSTALLATION_GUIDE.md#6-verify-the-pdf).

## Available repository commands

These commands are intended for contributors working in a clone of the repository, not for end users of the published package:

| Command | Purpose |
| --- | --- |
| `npm run check` | Type-safety, typecheck, unit/integration tests, and build. |
| `npm run package:smoke` | Build and validate the packed package surface. |
| `npm run test:e2e` | Real-PDF lifecycle and adversarial end-to-end tests. |
| `npm run test:e2e:interop` | Optional bidirectional pyHanko interoperability run. |

See [Contributing](CONTRIBUTING.md) and the [E2E Test Guide](test/e2e/README.md) for setup details.

## Future CLI work

A dedicated CLI would require an explicit product/API design for account loading, passphrase input, certificate/trust configuration, file output, exit codes, and safe secret handling. No CLI syntax is promised until that executable is implemented and documented.
