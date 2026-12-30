# MajikPAdES

[![Developed by Zelijah](https://img.shields.io/badge/Developed%20by-Zelijah-red?logo=github&logoColor=white&style=for-the-badge)](https://thezelijah.world) ![GitHub Sponsors](https://img.shields.io/github/sponsors/jedlsf?style=for-the-badge&label=Sponsors&link=https%3A%2F%2Fgithub.com%2Fsponsors%2Fjedlsf)

![npm](https://img.shields.io/npm/v/@majikah/majik-pades) ![npm downloads](https://img.shields.io/npm/dm/@majikah/majik-pades) [![Socket Badge](https://badge.socket.dev/npm/package/@majikah/majik-pades)](https://badge.socket.dev/npm/package/@majikah/majik-pades) [![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0) ![TypeScript](https://img.shields.io/badge/TypeScript-Ready-blue)

**Standards-based PDF signing and verification for the Majik ecosystem.**

MajikPAdES is a TypeScript library for creating and validating PDF digital signatures using the PAdES model defined by ETSI and ISO 32000. It combines Majik Key for key custody, Majik Signature for cryptographic signing operations, MajikX509 for X.509 and PKIX operations, and a dedicated PDF/CMS implementation for PAdES.

It creates standard PDF signatures. It does not place Majik's native MJKSIG envelope inside a PDF or replace the PDF/CMS signature format.

[![Click here for the full API reference](https://img.shields.io/badge/Click_here_for_the_full_API_reference-EA7F05?style=for-the-badge)](./API_REFERENCE.md)

---

## What it provides

- A high-level API for signing and verifying PDF documents.
- PAdES Baseline profile identifiers: B-B, B-T, B-LT, and B-LTA.
- Certificate signing request (CSR) creation from an unlocked Majik Key account.
- Explicit certificate-to-key matching and caller-controlled certificate trust.
- RFC 3161 signature timestamps and PDF document timestamps through configured providers.
- A two-signature Ed25519 + ML-DSA-65 workflow and support for the permitted ML-DSA-65 + ECDSA P-256 RFC 10073 composite algorithm.
- TypeScript declarations and ESM package exports.

The presence of an API or profile identifier does not, by itself, prove that a particular document conforms to that profile or that every PDF reader supports its algorithms. Verification reports the different checks separately. Read [Security](SECURITY.md) and [Architecture](docs/ARCHITECTURE.md) before relying on a result in a production trust workflow.

## Requirements

- Node.js 22.12.0 or later.
- A Majik Key account containing a signing key supported by the selected PAdES profile.
- A matching X.509 signer certificate for signing.
- An explicit trust policy and trust anchors when certificate-path trust is required.

## Install

```bash
npm install @majikah/majik-pades @majikah/majik-key
```

Majik Key, Majik Signature, MajikX509, and the PDF backend are declared runtime dependencies and are installed with MajikPAdES. Because the examples import Majik Key directly, list it as a direct dependency in your application as well.

## Quick start

The example below assumes that you already have an encrypted Majik Key JSON account and a DER-encoded end-entity certificate issued for one of its signing keys.

```js
import { readFile, writeFile } from "node:fs/promises";
import { MajikKey } from "@majikah/majik-key";
import {
  createMajikPAdESAdapters,
  MajikPAdES,
} from "@majikah/majik-pades";

const passphrase = process.env.MAJIK_KEY_PASSPHRASE;
if (!passphrase) {
  throw new Error("Set MAJIK_KEY_PASSPHRASE before running this example.");
}

const accountJson = await readFile("./signer-key.json", "utf8");
const account = MajikKey.fromJSON(accountJson);

await account.unlock(passphrase);
const { signatureAdapter } = createMajikPAdESAdapters(account);

try {
  const pdf = await readFile("./input.pdf");
  const certificate = await readFile("./signer-certificate.der");

  const result = await MajikPAdES.sign(pdf, account, {
    profile: "B-B",
    certificate,
    field: {
      name: "Signature-1",
      page: 0,
      rect: [0, 0, 180, 48],
    },
  });

  await writeFile("./signed.pdf", result.document);

  const reports = await MajikPAdES.verify(result.document, {
    signatureProviders: signatureAdapter.list(),
  });
  const report = reports.find(
    (item) => item.signatureFieldName === result.signatureFieldName,
  );

  if (!report || report.overall !== "valid") {
    throw new Error("The PDF signature did not pass integrity and PAdES verification.");
  }

  console.log("Signature:", report.overall);
  console.log("Certificate path:", report.certificatePath);
} finally {
  account.lock();
}
```

The `overall` result describes PDF integrity, cryptographic signature validity, and the PAdES result. Certificate-path trust and revocation are separate fields. Supply a trust provider and explicit trust anchors when your application needs to establish that the signer chains to an authority it trusts.

For a complete setup, CSR enrollment, signing, verification, hybrid signing, and trust explanation, see the [Installation Guide](INSTALLATION_GUIDE.md).

## Main API

`MajikPAdES.sign()` signs one PDF with an unlocked Majik Key account. `MajikPAdES.verify()` returns a report for each discovered PDF signature. Additional methods support CSR generation, account-bound hybrid signers, two-revision hybrid signing, and hybrid verification.

See the [API Reference](API_REFERENCE.md) for method signatures, options, result types, provider contracts, and package subpaths.

[![Click here for the full API reference](https://img.shields.io/badge/Click_here_for_the_full_API_reference-EA7F05?style=for-the-badge)](./API_REFERENCE.md)


## Documentation

| Guide | Purpose |
| --- | --- |
| [Installation Guide](INSTALLATION_GUIDE.md) | Copy-ready integration steps and complete examples. |
| [API Reference](API_REFERENCE.md) | Public API, options, return values, and package exports. |
| [CLI Guide](CLI_README.md) | Explains terminal usage and the current absence of a dedicated CLI. |
| [Architecture](docs/ARCHITECTURE.md) | Signing model, profiles, algorithms, PDF boundary, and standards. |
| [MajikX509 Integration](docs/MAJIKX509_INTEGRATION.md) | X.509/PKIX integration, adapter ownership, trust, and revocation boundaries. |
| [Pre-release Checklist](RELEASE_CHECKLIST.md) | Verification gates and publishing checks for the 0.2.0 pre-release. |
| [Security Policy](SECURITY.md) | Vulnerability reporting, trust model, and known limitations. |
| [Contributing](CONTRIBUTING.md) | Local setup, checks, and pull-request expectations. |
| [Agent Instructions](AGENTS.md) | Repository rules for coding agents and automated contributors. |
| [E2E Test Guide](test/e2e/README.md) | Real-PDF lifecycle and independent-validator test instructions. |

## Important distinctions

### Two-signature hybrid workflow

The Ed25519 + ML-DSA-65 workflow is an application-level orchestration profile. It creates two ordinary PAdES signatures in separate incremental PDF revisions. Each PDF signature has one CMS `SignerInfo`. This is not an RFC 10073 composite algorithm.

### RFC 10073 composite signature

The ML-DSA-65 + ECDSA P-256 composite uses one dedicated composite Majik Key identifier, one matching composite certificate, one CMS `SignerInfo`, and OID `1.3.6.1.5.5.7.6.45`. It is selected through the regular `sign()` API by passing that composite `keyId`. The ML-DSA-44 + Ed25519 and ML-DSA-65 + Ed25519 composite identifiers are recognized by the algorithm registry but are not currently enabled for PAdES signing by the policy mapping.

Do not treat a combination of separate key slots as a composite key.

## Project status

The repository contains implementations for the documented signing, verification, certificate-request, timestamp, long-term-validation, archival, certificate-parsing, and certificate-path workflows. External conformance and application interoperability must still be established against the exact standards edition, algorithm, PDF version, validator version, and test direction. The project does not claim universal compatibility with PDF readers or certificate authorities.

**Release stage: pre-release preparation for 0.2.0.** The release checklist records the verification and evidence gates that remain before publishing. The project does not claim universal PDF-reader compatibility, independent ETSI conformance, or suitability as a sandbox for hostile PDF parsing. Review [Security](SECURITY.md), [Architecture](docs/ARCHITECTURE.md), and the [Pre-release Checklist](RELEASE_CHECKLIST.md) before using it in regulated or production signing workflows.

## Contributing

Contributions are welcome. Start with [CONTRIBUTING.md](./CONTRIBUTING.md) for the development setup and pull-request process. Please report security vulnerabilities using the private process in [SECURITY.md](./SECURITY.md), not a public issue.

---

## License

[Apache License, Version 2.0](LICENSE).

---

## Author

Developed by **Josef Elijah Fabian (Zelijah)** | [Majikah Solutions OPC](https://majikah.solutions/about)

- **Developer**: [Josef Elijah Fabian](https://github.com/jedlsf)
- **GitHub**: [https://github.com/Majikah](https://github.com/Majikah)
- **Project Repository**: [https://github.com/Majikah/majik-pades](https://github.com/Majikah/majik-pades)

---

## Contact

- **Business Email**: [business@majikah.solutions](mailto:business@majikah.solutions)
- **Official Website**: [https://www.thezelijah.world](https://www.thezelijah.world)
- **Majikah Ecosystem**: [https://majikah.solutions](https://majikah.solutions)
