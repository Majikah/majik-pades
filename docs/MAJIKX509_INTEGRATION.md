# MajikX509 integration

## Responsibility boundaries

MajikPAdES consumes the published `@majikah/majik-x509` package for certificate and PKIX operations. It does not own a second ASN.1/X.509 parser or PKCS #10 encoder. The package declares MajikX509 as a runtime dependency, so it is installed automatically with MajikPAdES.

| Responsibility | Package |
| --- | --- |
| Key identity, lifecycle and private-key custody | Majik Key |
| Raw signature and verification handlers | Majik Signature |
| DER, X.509 certificates, SPKI, PKCS #10, PEM and RFC 5280 path validation | MajikX509 |
| CMS/CAdES, PDF ByteRange, PDF signature dictionaries and PAdES policy | MajikPAdES |

## Importing the adapters

The PAdES adapters are exported from the package root; application code does not need to import MajikX509 internals:

```ts
import {
  MajikX509CertificateProvider,
  MajikX509TrustProvider,
} from "@majikah/majik-pades";
```

Add `@majikah/majik-x509` as a direct application dependency only when your own application imports MajikX509 APIs independently of MajikPAdES.

## Integration adapters

- `MajikX509CertificateProvider` adapts MajikX509 certificate parsing and metadata to the PAdES certificate-provider contract.
- `MajikX509TrustProvider` adapts MajikX509 RFC 5280 path validation to the PAdES trust-provider contract. Trust anchors and validation time remain explicit.
- `createPAdESCertificateSigningRequest()` retains the current PAdES convenience API while delegating PKCS #10 construction, DER, PEM, SPKI and proof-of-possession signing to MajikX509.

## Trust and revocation

The trust adapter does not consult an operating-system trust store, fetch intermediates, perform AIA discovery, or retrieve CRL/OCSP evidence. Applications supply trust anchors, intermediates and validation time.

Revocation is disabled by default. To require it, configure `MajikX509TrustProvider` with `revocation.mode: "required"` and an application-owned evidence verifier. Missing, unknown, or invalid evidence must never be interpreted as good status.

## Compatibility

`NodeX509CertificateProvider` remains as a deprecated alias to avoid breaking existing imports. New code should use `MajikX509CertificateProvider`.

The PAdES protocol's CMS and PDF behavior remains owned by MajikPAdES. Native MJKSIG records are not inserted into PDF signature dictionaries.
