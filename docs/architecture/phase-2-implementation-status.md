# Phase 2 Implementation Status — PDF and CMS Foundation

**Status:** Core source implementation submitted in PR #6. Runtime verification and security/interoperability acceptance are pending.  
**Branch:** feat/phase-2-pdf-cms-foundation  
**Baseline:** Phase 1 merged in PR #5.

## Implemented source

### ASN.1

- First-party StrictAsn1Codec implements the Asn1Codec contract.
- DER encoding is deterministic and canonicalizes SET OF ordering.
- DER decoding rejects non-minimal tag/length encodings, malformed INTEGER/BOOLEAN/BIT STRING/NULL/OID values, constructed/primitive shape violations, truncation and trailing bytes.
- Bounded BER decoding supports constructed indefinite-length values.
- Explicit limits cover input bytes, nesting depth, node count and individual value length.
- The codec focuses on the CMS/PAdES ASN.1 forms used by this package; it is not yet a claim of complete semantic validation for all ASN.1 universal types.

### PDF ByteRange

- Strict two-segment ByteRange creation and validation.
- The excluded gap is defined as the complete Contents hexadecimal token, including the opening and closing angle brackets.
- Signed-byte extraction copies only the covered intervals.
- Fixed-capacity embedding replaces the token's hex payload without moving offsets.
- Empty segments, overlaps, non-zero initial offsets, range overflow, incomplete revision coverage and incorrect gaps are rejected.

### CMS

- Typed CMS ContentInfo, SignedData, SignerInfo, AlgorithmIdentifier, Attribute and signer-identifier models.
- DER encode/decode for detached or encapsulated SignedData, including certificates/revocation collections and SignerInfo attributes.
- Canonical ordering for DER SET OF values, including the context-specific implicit signedAttrs representation.
- Separate encoding for the signature input (universal DER SET) and the stored SignerInfo field (implicit [0]).
- Constructors for contentType, messageDigest and SHA-256 signingCertificateV2.
- Structural PAdES validation enforces detached id-data, one SignerInfo, matching digest OID, version relationships, and mandatory signed-attribute shape.

### PDF adapter

- Optional @cantoo/pdf-lib adapter, declared as peer range ^2.11.1 so pure CMS/ASN.1 consumers do not install the PDF backend automatically.
- Low-level signature dictionary and widget field creation.
- Incremental serialization with an explicit original-prefix equality check.
- Signature field inspection, ByteRange and Contents token mapping, subFilter extraction, FieldMDP lock reading and DocMDP permission reading.
- Fail-closed refusal to sign encrypted inputs and refusal to create a new field on DocMDP-certified documents.
- Resource options bound document bytes before parse, then check object/page counts and signature Contents size after parse.

### Package/test surface

- Root, ./asn1, ./pdf, ./cms and ./adapters/cantoo-pdf-lib exports.
- Unit tests authored for ASN.1, CMS, ByteRange and prepared signing-input extraction.
- Package smoke assertions authored for the new exports.
- Package lockfile root metadata synchronized with the optional peer declaration.

## Verification still pending

The source-authoring environment did not provide a clean, runnable checkout with local project dependencies, so none of these results is claimed:

    npm ci
    npm run type-safety
    npm run typecheck
    npm test
    npm run build
    npm run package:smoke
    npm run check

No CI workflow was added.

## Security and interoperability gates

1. **PDF parser resource limits:** document byte length is checked before parsing. Object and page limits are checked after Cantoo has parsed the file; they do not prevent parser-internal allocations. A pre-allocation resource-control strategy or a documented risk mitigation is still required.
2. **Incremental update:** the adapter compares every byte of the original input prefix with output after appending, but a real fixture must prove Cantoo's pinned version serializes the intended xref/trailer update and placeholder offsets.
3. **PDF revision chain and signature coverage:** the public revisionCount currently counts recognized startxref/%%EOF trailer pairs; it does not validate the full cross-reference /Prev chain or prove each revision boundary. Unit tests cover pure ByteRange operations; there are no executed integration fixtures for existing signatures, multi-revision PDFs, malformed xref/trailer data, or third-party producer PDFs.
4. **CMS algorithm parameters:** parameters are preserved as ASN.1 values. The Stage 2 validator checks structure and digest OID relationships but does not yet enforce every algorithm-specific parameter rule from the standards registry.
5. **Independent vectors:** CMS tests currently use internal encode/decode round trips. Independent ASN.1/CMS vectors have not yet been executed.
6. **Cryptographic verification/trust:** this stage does not hash the actual ByteRange, verify a SignerInfo signature value, parse certificates, validate certificate paths, or make trust/revocation decisions.
7. **PAdES profile conformance:** no B-B/B-T/B-LT/B-LTA conformance or Adobe/LibreOffice/DSS compatibility claim is made.

## Explicit limitations

- Encrypted PDF signing is rejected; the adapter does not provide a decryption workflow.
- When a document contains DocMDP certification, adding a new field is refused. Filling an existing empty signature field is not yet supported.
- FieldMDP locks are read and checked when a new field is requested; the adapter is not a complete PDF form-field lock-management engine.
- The optional Cantoo integration has not yet been compiled or executed against the installed peer package.
- The Stage 2 source implementation is a foundation for the subsequent PAdES B-B workflow, not an end-to-end signer or verifier.

See the [Stage 2 implementation plan](../superpowers/plans/2026-12-28-majik-pades-stage-2-implementation.md), [dependency decisions](dependency-decisions.md), [checklist](../../CHECKLIST.md), and [roadmap](../../ROADMAP.md).
