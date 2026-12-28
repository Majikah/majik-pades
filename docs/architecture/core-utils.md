# Core Utilities Architecture

The @majikah/majik-pades/utils subpath is a convenience facade over canonical core-domain logic. It is not a second implementation of PDF, CMS, ASN.1, cryptography, or validation. All shared implementation belongs under src/core; this design supersedes the earlier planned top-level src/utils/ directory.

## Canonical ownership and DRY rule

A rule or algorithm has one canonical implementation. Public utilities delegate to that owner or re-export its public functions.

| Concern | Canonical owner |
|---|---|
| ASN.1 DER/BER encoding and bounded parsing | src/core/asn1 |
| CMS SignedData, SignerInfo, attributes and payload encodings | src/core/cms |
| PDF signature dictionary, fields, ByteRange and revisions | src/core/pdf |
| PAdES profiles and baseline conformance | src/core/pades |
| Algorithm and signer provider resolution | src/core/crypto and adapters |
| Certificate parsing, PKCS#10 proof-of-possession requests, trust and revocation evaluation | src/core/certificate |
| Timestamp tokens and timestamp validation | src/core/timestamp |
| DSS/VRI and archival evidence | src/core/dss |
| Verification results and integrity analysis | src/core/validation |
| Shared untrusted-record and dense-array readers | src/core/security/untrusted-input.ts |
| Byte comparison, encoding, and stream collection | src/core/utils |

## Implemented utility modules

    src/core/utils/
    ├── index.ts
    ├── bytes.ts
    ├── base64.ts
    ├── stream.ts
    ├── file.ts
    ├── constructors.ts
    ├── errors.ts
    ├── payload.ts
    ├── parsing.ts
    ├── inspection.ts
    └── upgrades.ts

- index.ts: deliberate public barrel; implementation remains in the domain modules.
- bytes.ts, base64.ts, stream.ts: bounded, detached byte primitives. Collection sizes and total bytes are capped independently.
- file.ts: re-exports the exact Majik Signature FileLike type and normalizes Blob, File, Uint8Array, and ArrayBuffer into detached bytes under package ceilings.
- constructors.ts: immutable constructors for key references, validated PDF signature-field options, and the high-level MajikPAdES.sign() request options.
- errors.ts: consistent formatting of unknown thrown values.
- payload.ts: convenience aliases for the canonical CMS signed-attribute, PDF ByteRange, Contents, and SignedData functions. It never calls the native MJKSIG payload builder.
- parsing.ts: convenience aliases over the bounded CMS parser and structural validator; it does not add a permissive parser.
- inspection.ts: immutable summaries of an already-parsed PDF snapshot. It performs no file reads, parser work, network calls, or trust decisions.
- upgrades.ts: deterministic planning of the evidence steps needed to move between validated PAdES levels. It never performs TSA/OCSP/CRL requests or mutates a PDF.

Profile descriptors and lookups remain owned by src/core/pades/profiles.ts; the utility barrel re-exports the existing helpers rather than maintaining a second profile catalogue.

## Migration policy

No generic migrations.ts is exposed yet. The SDK does not currently have a separately versioned persisted configuration or unsigned request schema that needs migration. Adding a generic migration API without a real source schema would invent compatibility behavior. When a versioned configuration or unsigned request format is introduced, its migration will be pure and explicit under src/core/utils; it must never rewrite historical signed PDF bytes or reinterpret existing signatures under a newer policy.

Upgrade planning is available now because the B-B/B-T/B-LT/B-LTA level transitions have concrete service boundaries. planPAdESUpgrade() accepts validated source and target profile IDs and returns effectful steps for the service layer to execute.

## Purity and effect boundaries

Utilities should be deterministic for equivalent explicit inputs, avoid mutating caller-owned values, and never acquire implicit ambient context. CSR creation is intentionally not part of this pure utility barrel: it is an explicit key-backed certificate service operation that requires an unlocked Majik Key account and signs a PKCS#10 request. They must not:

- retrieve, unlock, persist, or use private keys;
- sign or verify by reaching into a key store;
- access the filesystem or write a PDF;
- perform HTTP, TSA, OCSP, CRL, or certificate-discovery requests;
- mutate PDF revisions or renew archival timestamps;
- discover system trust roots implicitly;
- read the ambient clock when time affects the result.

normalizeToBytes() is an explicit input-normalization boundary: it reads the supplied Blob/File bytes, but performs no path lookup or other filesystem/network access. It validates the declared and materialized size and returns an owned copy. Signing, trust validation, timestamp acquisition, and PDF revision mutation remain in the facade, services, and injected providers.

Shared security readers live under src/core/security rather than being duplicated in each service. They read own data descriptors without invoking accessors and reject malformed, sparse, or unsupported records at the relevant untrusted boundaries.

## Public package entry point

The package export map contains the exact utility target:

    {
      "./utils": {
        "types": "./dist/core/utils/index.d.ts",
        "import": "./dist/core/utils/index.js",
        "default": "./dist/core/utils/index.js"
      }
    }

Root exports re-export the same barrel. Package-smoke tests assert the ESM utility surface and generated declaration files; execution of the current branch remains an outstanding verification gate.

## Required tests

- identical explicit inputs produce equivalent results;
- caller-owned objects and byte arrays are not unexpectedly mutated;
- accessors, sparse arrays, invalid ranges, and oversized inputs fail closed;
- utility parsing delegates to canonical bounded CMS/PDF/ASN.1 implementations;
- upgrade planning is deterministic and effect-free;
- migration tests are added only when a real versioned configuration or unsigned request schema exists;
- ./utils and root exports resolve to the same implementations and declarations.
