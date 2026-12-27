# Core Utilities Architecture

The `@majikah/majik-pades/utils` subpath is a convenience facade over shared domain logic. It is not a second implementation of PDF, CMS, ASN.1, cryptography, or validation. This design supersedes the earlier planned top-level `src/utils/` directory; do not maintain both trees.

## Canonical ownership and DRY rule

A rule or algorithm must have one canonical implementation under `src/core`. Utility functions call that implementation or re-export it. If a helper duplicates parsing, encoding, normalization, validation, or upgrade logic already present in a domain module, the duplicate must be removed.

| Concern | Canonical owner |
|---|---|
| ASN.1 DER/BER encoding and bounded parsing | `src/core/asn1` |
| CMS SignedData, SignerInfo, attributes and payload encodings | `src/core/cms` |
| PDF signature dictionary, fields, ByteRange and revisions | `src/core/pdf` |
| PAdES profiles and baseline conformance | `src/core/pades` |
| Algorithm and signer provider resolution | `src/core/crypto` and adapters |
| Certificate, trust and revocation evaluation | `src/core/certificate` |
| Timestamp tokens and timestamp validation | `src/core/timestamp` |
| DSS/VRI and archival evidence | `src/core/dss` |
| Verification results and integrity analysis | `src/core/validation` |

## Target modules

```text
src/core/utils/
├── index.ts
├── bytes.ts
├── base64.ts
├── stream.ts
├── payload.ts
├── constructors.ts
├── parsing.ts
├── inspection.ts
├── profiles.ts
├── migrations.ts
├── upgrades.ts
└── validation.ts
```

- **index.ts:** explicit public barrel; no accidental export of private implementation modules.
- **bytes.ts, base64.ts, stream.ts:** generic shared pure primitives consolidated from the earlier planned top-level `src/utils/` folder. Keep one canonical implementation and have domain modules delegate to it.
- **payload.ts:** convenience builders for standard CMS/PAdES digest and signed-attribute inputs. Delegates to `core/pdf` and `core/cms`; never calls the Majik native MJKSIG payload builder.
- **constructors.ts:** deterministic constructors for validated request objects, options, and PDF signature-field specifications. No key access or document mutation.
- **parsing.ts:** convenience entry points over the canonical bounded parsers. No permissive alternate parse path.
- **inspection.ts:** summaries over already parsed PDF/signature snapshots. No filesystem, network, or ambient trust discovery.
- **profiles.ts:** get/list/require helpers over the single PAdES profile registry.
- **migrations.ts:** versioned normalization/migration for configuration and unsigned request data. It must never rewrite or reinterpret historical signed PDF bytes.
- **upgrades.ts:** pure planning of evidence/augmentation steps from a supplied inspection/validation snapshot and explicit options. It does not contact a TSA/OCSP/CRL service or write an incremental PDF revision.
- **validation.ts:** pure preflight/normalization functions delegating to the shared validation and PAdES conformance engine.

## Purity contract

A utility is pure when its result depends only on explicit arguments, it does not mutate caller-owned input, and it performs no hidden I/O or global-state access. When time, trust anchors, policy, limits, or validation context affect the result, the caller supplies them.

Utilities must not:
- retrieve, unlock, persist, or use private keys;
- sign or verify by reaching into a key store;
- access the filesystem or write a PDF;
- perform HTTP, TSA, OCSP, CRL, or certificate-discovery requests;
- mutate PDF revisions or renew archival timestamps;
- discover system trust roots implicitly;
- read the ambient clock when time affects the result.

Those operations belong in the facade/services and injected providers. Utility outputs are inputs to those effectful operations.

## Public package entry point

The package export map will contain:

```json
{
  "./utils": {
    "types": "./dist/core/utils/index.d.ts",
    "import": "./dist/core/utils/index.js",
    "default": "./dist/core/utils/index.js"
  }
}
```

The `./utils` target is exactly `dist/core/utils/index`. Root exports may re-export stable helpers, but they must resolve to the same canonical implementations. Package-smoke tests verify both runtime ESM and declaration resolution.

## Required tests

- identical explicit inputs produce equivalent results;
- caller-owned objects and byte arrays are not unexpectedly mutated;
- utility parsing uses the same limits and diagnostics as direct parser calls;
- all utility delegates call canonical core implementations;
- migration does not alter signed PDF bytes;
- upgrade planning is deterministic and effect-free;
- no utility imports a key-store, filesystem, HTTP, or TSA client implementation;
- `./utils` and root exports resolve to the same implementation and types.
