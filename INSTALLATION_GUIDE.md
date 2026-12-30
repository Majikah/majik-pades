# Installation Guide

This guide shows how to add MajikPAdES to a Node.js application, prepare a signing key and certificate, create a PDF signature, and verify the result.

The examples use JavaScript ESM so they can be copied into a `.mjs` file and run with Node.js. TypeScript declarations are included in the package.

## 1. Requirements

- Node.js 22.12.0 or later.
- npm.
- An encrypted Majik Key account.
- A CA-issued X.509 certificate that matches a signing key in that account.
- A PDF file to sign.

MajikPAdES does not issue certificates and is not a certificate authority. You can create a certificate signing request with this package, but a certificate authority must review and issue the certificate.

## 2. Install the packages

Install MajikPAdES and Majik Key:

```bash
npm install @majikah/majik-pades @majikah/majik-key
```

Majik Key, Majik Signature, MajikX509, and the PDF backend are all declared runtime dependencies of MajikPAdES. Because the application code imports Majik Key directly, include it explicitly in your application's dependencies, as shown above. Apply the same rule to any other package your application imports directly.

Create an ESM project if you do not already have one:

```bash
npm pkg set type=module
```

## 3. Prepare and unlock your Majik Key account

MajikPAdES signs through an unlocked Majik Key account. The following example loads an encrypted account file. Imported JSON accounts start locked.

Set the passphrase outside your source code:

```bash
# macOS or Linux
export MAJIK_KEY_PASSPHRASE="your-account-passphrase"

# PowerShell
$env:MAJIK_KEY_PASSPHRASE = "your-account-passphrase"
```

Create `load-key.mjs`:

```js
import { readFile } from "node:fs/promises";
import { MajikKey } from "@majikah/majik-key";

const passphrase = process.env.MAJIK_KEY_PASSPHRASE;
if (!passphrase) {
  throw new Error("MAJIK_KEY_PASSPHRASE is required.");
}

const encryptedAccount = await readFile("./signer-key.json", "utf8");
const account = MajikKey.fromJSON(encryptedAccount);

await account.unlock(passphrase);

if (account.isLocked) {
  throw new Error("The Majik Key account is still locked.");
}

console.log("The signing account is unlocked.");
account.lock();
```

Run it:

```bash
node load-key.mjs
```

Keep the recovery phrase and passphrase separate from the encrypted account file. Never put either secret in source control or a code example.

## 4. Create a certificate signing request

A PDF signer certificate identifies the public key that signs the PDF. MajikPAdES can create a PKCS#10 certificate signing request (CSR) from a signing key in your unlocked Majik Key account.

A CSR proves that the account can sign for the requested public key. It is not a certificate. The certificate authority decides whether to issue a certificate and controls the issuer, serial number, validity period, certificate signature, and extensions.

Create `create-csr.mjs`:

```js
import { readFile, writeFile } from "node:fs/promises";
import { KeyId, MajikKey } from "@majikah/majik-key";
import { MajikPAdES } from "@majikah/majik-pades";

const passphrase = process.env.MAJIK_KEY_PASSPHRASE;
if (!passphrase) {
  throw new Error("MAJIK_KEY_PASSPHRASE is required.");
}

const encryptedAccount = await readFile("./signer-key.json", "utf8");
const account = MajikKey.fromJSON(encryptedAccount);

await account.unlock(passphrase);

try {
  const request = await MajikPAdES.createCertificateSigningRequest(account, {
    keyId: KeyId.ED25519,
    subject: {
      commonName: "Example Signing Identity",
      organizationName: "Example Organization",
      countryName: "PH",
    },
  });

  await writeFile(request.fileName, request.der);
  console.log("Created:", request.fileName);
} finally {
  account.lock();
}
```

Run it:

```bash
node create-csr.mjs
```

Submit the resulting `.csr.der` or `.pem` request to a certificate authority that supports the key algorithm. The CA must return an end-entity X.509 certificate whose public key matches the Majik Key slot. The request asks for a digital-signature KeyUsage, but the CA controls the extensions it actually issues.

A newly created Majik Key account includes Ed25519. Other algorithms, including ML-DSA-65, must be present in the account before you can request a certificate for them.

## 5. Sign a PDF

Save the certificate returned by your CA as DER-encoded bytes, for example `signer-certificate.der`.

Create `sign-pdf.mjs`:

```js
import { readFile, writeFile } from "node:fs/promises";
import { MajikKey } from "@majikah/majik-key";
import { MajikPAdES } from "@majikah/majik-pades";

const passphrase = process.env.MAJIK_KEY_PASSPHRASE;
if (!passphrase) {
  throw new Error("MAJIK_KEY_PASSPHRASE is required.");
}

const [accountJson, pdf, certificate] = await Promise.all([
  readFile("./signer-key.json", "utf8"),
  readFile("./input.pdf"),
  readFile("./signer-certificate.der"),
]);

const account = MajikKey.fromJSON(accountJson);
await account.unlock(passphrase);

try {
  const result = await MajikPAdES.sign(pdf, account, {
    profile: "B-B",
    certificate,
    field: {
      name: "Signature-1",
      page: 0,
      rect: [0, 0, 180, 48],
      reason: "Approved",
    },
  });

  await writeFile("./signed.pdf", result.document);
  console.log("Saved signed PDF. Signature field:", result.signatureFieldName);
} finally {
  account.lock();
}
```

Run it:

```bash
node sign-pdf.mjs
```

The input PDF and certificate are passed as Node.js `Buffer` objects. A Buffer is a `Uint8Array`, which is an accepted file input. The result's `document` is a new `Uint8Array` containing the signed PDF revision.

The signature field's `page` is zero-based. The `rect` value is `[left, bottom, right, top]` in PDF page coordinates. Use a zero-size or otherwise suitable rectangle according to your PDF viewer's display requirements.

## 6. Verify the PDF

Create `verify-pdf.mjs`:

```js
import { readFile } from "node:fs/promises";
import { MajikKey } from "@majikah/majik-key";
import {
  createMajikPAdESAdapters,
  MajikPAdES,
} from "@majikah/majik-pades";

const [pdf, accountJson] = await Promise.all([
  readFile("./signed.pdf"),
  readFile("./signer-key.json", "utf8"),
]);
const account = MajikKey.fromJSON(accountJson);
const { signatureAdapter } = createMajikPAdESAdapters(account);
const reports = await MajikPAdES.verify(pdf, {
  signatureProviders: signatureAdapter.list(),
});

if (reports.length === 0) {
  throw new Error("No PDF signatures were found.");
}

for (const report of reports) {
  console.log({
    field: report.signatureFieldName,
    overall: report.overall,
    pdfIntegrity: report.pdfIntegrity,
    cryptographicSignature: report.cryptographicSignature,
    certificatePath: report.certificatePath,
    revocation: report.revocation,
    timestamp: report.timestamp,
    profileConformance: report.profileConformance,
    documentModifications: report.documentModifications,
  });
}

if (reports.some((report) => report.overall !== "valid")) {
  throw new Error("At least one signature did not pass the cryptographic and PAdES checks.");
}
```

Run it:

```bash
node verify-pdf.mjs
```

Verification does not automatically make an embedded certificate trusted. To establish certificate trust, provide a `TrustProvider` implementation and explicit `trustAnchors` through `PAdESVerifyOptions`. MajikPAdES includes `MajikX509TrustProvider`, which delegates RFC 5280 path construction and validation to MajikX509. The provider does not discover system roots, fetch intermediates, or acquire CRL/OCSP data.

```js
import { readFile } from "node:fs/promises";
import { MajikKey } from "@majikah/majik-key";
import {
  createMajikPAdESAdapters,
  MajikPAdES,
  MajikX509TrustProvider,
} from "@majikah/majik-pades";

const [pdf, accountJson, rootCertificateDer, intermediateCertificateDer] =
  await Promise.all([
    readFile("./signed.pdf"),
    readFile("./signer-key.json", "utf8"),
    readFile("./root-ca.der"),
    readFile("./intermediate-ca.der"),
  ]);
const account = MajikKey.fromJSON(accountJson);
const { signatureAdapter } = createMajikPAdESAdapters(account);

const reports = await MajikPAdES.verify(pdf, {
  signatureProviders: signatureAdapter.list(),
  trustProvider: new MajikX509TrustProvider(),
  trustAnchors: [rootCertificateDer],
  intermediates: [intermediateCertificateDer],
  validationTime: new Date(),
});
```

The verification providers must match the signer's CMS algorithm. The examples use the public Majik Signature handler registry via `createMajikPAdESAdapters(account)`; applications can instead pass their own compatible providers.

Do not treat an `indeterminate` certificate path or revocation status as trusted. Configure a revocation evidence verifier explicitly when the application requires revocation checking.

## 7. Use trusted timestamps and long-term validation

B-T requires a complete RFC 3161 timestamp configuration. That includes a timestamp transport provider, TSA signature-verification providers, a certificate trust provider, and explicit TSA trust anchors. The timestamp token must be validated; receiving a token is not enough.

B-LT and B-LTA also need validation material and trust decisions for the signer and timestamp authority. Supply those through the certificate, validation-material, and trust provider contracts documented in the [API Reference](API_REFERENCE.md). MajikPAdES does not silently fetch system trust roots or turn embedded certificates into trust anchors.

## 8. Use the Ed25519 + ML-DSA-65 two-signature workflow

This workflow uses two separate key slots and two matching certificates. The account must contain both Ed25519 and ML-DSA-65. Majik Key's default key set includes Ed25519; request or add ML-DSA-65 when preparing the account.

```js
import { readFile, writeFile } from "node:fs/promises";
import { MajikKey } from "@majikah/majik-key";
import { MajikPAdES } from "@majikah/majik-pades";

const passphrase = process.env.MAJIK_KEY_PASSPHRASE;
if (!passphrase) throw new Error("MAJIK_KEY_PASSPHRASE is required.");

const [accountJson, pdf, ed25519Certificate, mlDsa65Certificate] =
  await Promise.all([
    readFile("./signer-key.json", "utf8"),
    readFile("./input.pdf"),
    readFile("./ed25519-certificate.der"),
    readFile("./ml-dsa-65-certificate.der"),
  ]);

const account = MajikKey.fromJSON(accountJson);
await account.unlock(passphrase);

try {
  const signer = await MajikPAdES.signerFromKey(account, {
    certificates: {
      ed25519: ed25519Certificate,
      mlDsa65: mlDsa65Certificate,
    },
  });

  const result = await MajikPAdES.signHybrid(pdf, signer, {
    ed25519: {
      profile: "B-B",
      field: { name: "Signature-Ed25519", page: 0, rect: [0, 0, 180, 48] },
    },
    mlDsa65: {
      profile: "B-B",
      field: { name: "Signature-ML-DSA-65", page: 0, rect: [0, 60, 180, 108] },
    },
  });

  await writeFile("./signed-hybrid.pdf", result.document);
} finally {
  account.lock();
}
```

This creates two ordinary PAdES signatures in two incremental revisions. Each signature has one CMS `SignerInfo`. It is not an RFC 10073 composite algorithm.

## 9. Use the RFC 10073 composite algorithm

The ML-DSA-65 + ECDSA P-256 composite is a single algorithm with its own dedicated Majik Key key identifier and matching composite X.509 certificate. Select it through the normal `sign()` call:

```js
import { KeyId } from "@majikah/majik-key";

const result = await MajikPAdES.sign(pdf, account, {
  profile: "B-B",
  keyId: KeyId.COMPOSITE_ML_DSA_65_ECDSA_P256,
  certificate: compositeSignerCertificate,
  field: {
    name: "Composite-Signature-1",
    page: 0,
    rect: [0, 0, 200, 52],
  },
});
```

The example assumes `pdf`, `account`, and `compositeSignerCertificate` have already been loaded and that the account is unlocked. The certificate must contain the matching composite SubjectPublicKeyInfo. This is one composite signature and one CMS `SignerInfo`, unlike the two-revision orchestration workflow above.

## 10. Learn more

- [API Reference](API_REFERENCE.md) — complete public signatures and option types.
- [Architecture](docs/ARCHITECTURE.md) — profiles, cryptographic policy, PDF processing, and trust boundaries.
- [Security Policy](SECURITY.md) — known limitations and vulnerability reporting.
- [CLI Guide](CLI_README.md) — using Node.js scripts from a terminal. There is no dedicated MajikPAdES executable at this time.
- [MajikX509 Integration](docs/MAJIKX509_INTEGRATION.md) — certificate parsing, PKIX trust, and revocation adapter boundaries.
- [Pre-release Checklist](RELEASE_CHECKLIST.md) — verification and publishing gates for the 0.2.0 pre-release.
