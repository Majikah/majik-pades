# Certificate Enrollment and Hybrid Signer Lifecycle

This document defines how Majik Key signing keys become eligible PAdES signer identities without turning Majik Key into a certificate authority.

## Roles

- **Majik Key** owns signing keypairs and controls access to private-key operations.
- **Majik Signature** provides the public cryptographic signature handlers.
- **MajikPAdES** constructs PKCS#10 requests, checks algorithm and certificate/key correspondence, and binds issued certificates to the PDF-signing services.
- **The certificate authority (CA)** decides whether to issue a certificate and owns the certificate issuer DN, serial number, validity interval, signature, and issuance policy.

Majik Key does not contain a CA issuer key or an independently verified organizational identity. Issuer-name strings supplied by an application cannot replace a CA signature.

## 1. Create a PKCS#10 request

For each key to be certified, call:

```ts
const request = await MajikPAdES.createCertificateSigningRequest(
  unlockedKey,
  {
    keyId: KeyId.ED25519,
    subject: {
      commonName: "Signing Identity",
      organizationName: "Example Organization",
      countryName: "PH",
    },
  },
);
```

The result includes:

- `der`: DER-encoded PKCS#10 CertificationRequest bytes.
- `pem`: PEM presentation of the same request.
- `fileName`: suggested `.csr.der` filename.
- `keyId` and `signatureAlgorithm`: key and proof-of-possession algorithm metadata.
- `subject`: detached subject-name snapshot.

The request's CertificationRequestInfo contains the subject distinguished name, SubjectPublicKeyInfo, and requested attributes. MajikPAdES signs the exact DER CertificationRequestInfo bytes through Majik Signature and Majik Key's scoped private-key boundary. The request includes a PKCS#9 extensionRequest asking for a critical KeyUsage containing digitalSignature. The CA may apply its own extension policy and need not honor that request.

Create one CSR per hybrid component key. Submit both requests to a CA that supports the relevant subject public-key algorithms and obtain two corresponding end-entity certificates.

A CSR is not an issued certificate. It does not contain a CA issuer DN, CA-assigned serial number, validity interval, CA signature, or a trust chain.

## 2. Bind issued certificates to the unlocked account

After receiving the two DER X.509 certificates, call:

```ts
const signer = await MajikPAdES.signerFromKey(unlockedKey, {
  certificates: {
    ed25519: ed25519CertificateDer,
    mlDsa65: mlDsa65CertificateDer,
  },
});
```

The factory requires the account to be unlocked and contain both required key slots. It checks:

1. Current Majik Key lifecycle eligibility and both key slots.
2. Matching Majik Signature handlers and CMS/X.509 mappings.
3. The full SubjectPublicKeyInfo AlgorithmIdentifier in each certificate (OID and parameters), compared against the registered mapping.
4. An end-entity certificate (not a CA certificate).
5. KeyUsage containing digitalSignature or contentCommitment.
6. Exact correspondence between each certificate public key and its Majik Key account slot.

The factory does not decide whether the certificate chains to a trusted root or whether the CA is authorized for a given business identity. Those remain explicit validation/trust policy decisions at verification time.

## 3. Sign with a reusable handle

```ts
const result = await MajikPAdES.signHybrid(pdfFile, signer, {
  ed25519: {
    profile: "B-B",
    field: ed25519Field,
  },
  mlDsa65: {
    profile: "B-B",
    field: mlDsa65Field,
  },
});
```

The result remains two ordinary PAdES signatures in separate incremental revisions, each with one CMS SignerInfo. The reusable handle contains certificate bytes, public provider references, and account-bound key references, not raw private-key bytes. The account is the only private-key custodian. Locking the account prevents the handle from performing further signing operations.

For one-off use, the original account-plus-certificates form remains supported:

```ts
await MajikPAdES.signHybrid(pdfFile, unlockedKey, {
  certificates: {
    ed25519: ed25519CertificateDer,
    mlDsa65: mlDsa65CertificateDer,
  },
  ed25519: { profile: "B-B", field: ed25519Field },
  mlDsa65: { profile: "B-B", field: mlDsa65Field },
});
```

## Self-signed certificates are a separate policy

It is technically possible to use a subject key to create a self-signed certificate, but that does not produce a CA-issued identity. The subject and issuer names would normally be the same, and relying parties would need to explicitly install or pin that certificate as a trust anchor. This PR does not silently generate self-signed certificates as a substitute for CA enrollment.

## Security and verification status

The CSR and certificate-binding code is covered by new integration tests for Ed25519 and ML-DSA-65 proof of possession, unlocked-account enforcement, certificate/key mismatch, reusable signer operation, and account locking. The branch's local typecheck, full test suite, build, and package-smoke execution have not yet been run. Real CA issuance and independent PAdES/PKI validation remain outstanding.
