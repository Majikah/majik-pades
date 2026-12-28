# Phase 2 Implementation Status — PDF and CMS Foundation

**Status:** Core source implementation submitted in PR #6. Runtime verification, parser-hardening and interoperability acceptance remain pending.  
**Branch:** feat/phase-2-pdf-cms-foundation  
**Baseline:** Phase 1 merged in PR #5.

## Implemented source

### ASN.1

- First-party StrictAsn1Codec implements the Asn1Codec contract.
- DER encoding is deterministic and canonicalizes SET OF ordering.
- DER decoding rejects non-minimal tag/length encodings, malformed INTEGER/BOOLEAN/BIT STRING/NULL/OID values, constructed/primitive shape violations, truncation and trailing bytes.
- Bounded BER decoding supports constructed indefinite-length values.
- Explicit limits cover input bytes, nesting depth, node count and individual value length.
- The codec focuses on CMS/PAdES ASN.1 forms used by this package; it is not yet a claim of complete semantic validation for every ASN.1 universal type.
- ASN1js is not a runtime dependency in this phase. Independent ASN.1/CMS vectors remain a mandatory acceptance gate.

### PDF ByteRange and CMS

- Strict two-segment ByteRange creation and validation.
- The excluded gap is the complete Contents hexadecimal token, including angle brackets.
- Signed-byte extraction copies only the covered intervals.
- Fixed-capacity embedding replaces the token's hex payload without moving offsets.
- Typed CMS ContentInfo, SignedData, SignerInfo, AlgorithmIdentifier and Attribute models.
- Canonical signedAttrs signature input is encoded as universal DER SET while SignerInfo stores the implicit [0] representation.
- Structural PAdES validation enforces detached id-data, one SignerInfo, version relationships, matching digest OID and required signed-attribute shape.
- CMS and signing policy remain first-party; LibPDF's built-in CMS/signing path is not authoritative.

### PDF engine adapter

- Required direct runtime dependency @libpdf/core@0.5.4, isolated behind PdfBackend and dynamically loaded when the adapter is first instantiated.
- Strict parsing uses PDF.load(bytes, { lenient: false }); documents recovered through brute-force parsing are rejected.
- Reads signature fields, signature dictionaries, ByteRange, Contents, subFilter, FieldMDP locks and DocMDP permission metadata.
- Creates an unsigned signature field/widget and a Majik-owned signature dictionary with fixed ByteRange and Contents placeholders. The adapter uses LibPDF `SignatureField.addWidget()` to keep the field widget cache consistent and adds the widget reference to the target page Annots array.
- Checks LibPDF's incremental-save blocker and refuses to use a full rewrite for signing preparation.
- Checks the configured document byte limit on input before parsing and on serialized output after save; uses incremental serialization and compares the entire original input byte prefix against the output.
- Locates fixed placeholders with linear-time scanning, patches the ByteRange, validates DER length and zero padding, and embeds validated detached CMS using first-party MajikPAdES utilities.
- Encrypted signing is rejected. New fields on DocMDP-certified documents are refused until compliant pre-existing empty-field signing is implemented.

### Dependency boundary

- The seven support dependencies used by LibPDF are not copied into MajikPAdES direct dependencies.
- MajikPAdES does not directly import LibPDF's internal parser, writer, ASN.1 or CMS implementation.
- asn1js remains a potential independent-vector oracle/future certificate parser.
- pkijs remains a potential future X.509/CRL/OCSP/TSP structure layer; its Web Crypto operations do not replace Majik Signature.
- The ownership and fork criteria are documented in [PDF Engine Boundary and Dependency Policy](pdf-engine-boundary.md).

### Package/test surface

- Root, ./asn1, ./pdf, ./cms and ./adapters/libpdf-core exports.
- Unit tests authored for ASN.1, CMS, ByteRange and prepared signing-input extraction.
- Package smoke assertions authored for the new exports.
- Package lockfile contains the pinned direct LibPDF dependency and its resolved runtime dependency graph.

## Verification still pending

The source-authoring environment does not provide a clean, runnable checkout with project dependencies. None of these results is claimed:

    npm ci
    npm run type-safety
    npm run typecheck
    npm test
    npm run build
    npm run package:smoke
    npm run check

No CI workflow was added.

## Security and interoperability gates

1. **PDF parser resource limits:** input byte length is checked before parsing and the serialized output size is checked after saving. Object-number high-water mark and page limits are checked after parsing. The public LibPDF parse options do not expose complete pre-allocation caps for object graphs, decompressed stream bytes, nesting or CPU time. Strict parsing and input-byte limits are not complete hostile-input isolation.
2. **Incremental update:** the adapter checks output size and preserves the original input byte prefix; real fixtures must prove xref/trailer correctness, /Prev chain handling, placeholder offsets and the exact pinned peer runtime.
3. **Revision-chain validation:** exposed revision count still recognizes startxref/%%EOF pairs; it does not validate the full cross-reference /Prev chain or prove each revision boundary.
4. **CMS algorithm parameters:** parameters are preserved as ASN.1 values. The validator does not yet enforce every algorithm-specific parameter rule from the standards registry.
5. **Independent vectors:** CMS tests currently include internal encode/decode round trips. Independent ASN.1/CMS vectors have not yet been executed.
6. **Cryptographic verification/trust:** this stage does not hash the actual ByteRange for signing, verify a SignerInfo signature value, parse certificates, validate certificate paths, or make trust/revocation decisions.
7. **PAdES profile conformance:** no B-B/B-T/B-LT/B-LTA conformance or Adobe/LibreOffice/DSS compatibility claim is made.

## Explicit limitations

- Encrypted PDF signing is rejected; there is no decryption workflow in this adapter.
- When a document contains DocMDP certification, adding a new field is refused. Filling an existing empty signature field is not yet supported.
- FieldMDP locks are read and checked when a new field is requested; this is not a complete form-field lock-management engine.
- LibPDF remains a beta candidate pinned at 0.5.4; this adapter has not yet been compiled or executed against the installed peer.
- PDF parser object and decompression allocation risk remains open. The adapter must not be described as fully hardened against arbitrary hostile PDFs.
- The Stage 2 source implementation is a foundation for the later PAdES B-B workflow, not an end-to-end signer or verifier.

See [Stage 2 plan](../superpowers/plans/2026-12-28-majik-pades-stage-2-implementation.md), [dependency decisions](dependency-decisions.md), [PDF engine boundary](pdf-engine-boundary.md), [checklist](../../CHECKLIST.md), and [roadmap](../../ROADMAP.md).
