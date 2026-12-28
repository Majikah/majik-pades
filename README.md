# MajikPAdES

**Standards-compliant PDF digital signing and validation, powered by Majik cryptography.**

MajikPAdES is the planned PDF interoperability library for the Majik ecosystem. Its purpose is to create and validate PDF signatures conforming to ETSI PAdES and the PDF digital-signature model defined by ISO 32000.

The library is designed to reuse the public low-level signing and verification primitives from [Majik Signature](https://github.com/Majikah/majik-signature) and key custody from [Majik Key](https://github.com/Majikah/majik-key), while maintaining an independent PDF/CMS implementation. Majik Key and Majik Signature are also the authoritative sources for usable key/algorithm capabilities; MajikPAdES intersects those registries with standards mappings and ETSI policy rather than maintaining its own supported-algorithm catalogue. Majik's native MJKSIG canonical payload and envelope are not used as the PAdES signing payload.

## Project status

**Phase 0 complete — architecture and repository foundation.**

The repository currently contains approved architecture and implementation planning only. Stage 1 implementation has not started. Signing, verification, PDF mutation, CMS encoding, and PAdES conformance have not yet been implemented.

See:

- [Master plan](MASTERPLAN.md)
- [Roadmap](ROADMAP.md)
- [Implementation checklist](CHECKLIST.md)
- [Phase 0 close-out](docs/architecture/phase-0-closeout.md)
- [Stage 1 implementation plan](docs/superpowers/plans/2026-12-28-majik-pades-stage-1-implementation.md)
- [Architecture design specification](docs/superpowers/specs/2026-12-28-majik-pades-design.md)
- [Standards references](docs/standards/references.md)
- [Interoperability matrix](docs/architecture/interoperability-matrix.md)
- [PAdES profiles and algorithm capability policy](docs/architecture/profile-model-and-algorithm-policy.md)
- [Core utilities architecture](docs/architecture/core-utils.md)
- [Platform interoperability strategy](docs/architecture/platform-interoperability.md)
- [Profiles and utilities design addendum](docs/superpowers/specs/2026-12-28-majik-pades-profiles-and-utils-design.md)

## Design principles

1. **Standards first.** Produce ordinary PDF signatures using the standardized PDF signature dictionary, CMS/CAdES SignedData, and PAdES baseline profiles. Do not invent a proprietary PDF signature encoding.
2. **Reuse Majik cryptography.** Use public low-level APIs exported by Majik Signature. Do not call its high-level native signing operation for PAdES documents.
3. **Keep key custody in Majik Key.** PAdES adapters request signing operations; they do not create a parallel private-key store.
4. **Keep protocols versioned.** Majik's protocol version governs API and policy evolution, not a proprietary payload inside the PDF.
5. **Be crypto-agile and fail closed.** Derive signing capabilities from the intersection of Majik Key's public algorithm registry, Majik Signature's public handler registry, valid CMS/X.509 mappings, certificate/key binding, and the applicable ETSI cryptographic policy. Do not maintain a duplicate algorithm catalogue or silently fall back.
6. **Keep PAdES profiles normative.** Expose ETSI-defined document-conformance levels separately from algorithm presets; use one shared conformance engine for signing, verification, inspection, and upgrade planning.
7. **Separate integrity from trust.** A valid cryptographic signature is not, by itself, proof that the certificate chains to a trusted authority or that the signer was authorized.
8. **Preserve PDF revisions.** Signing and later validation must respect incremental updates, ByteRange coverage, signature fields, and document permissions.

## Planned package

- Package: `@majikah/majik-pades`
- Module format: TypeScript / ESM
- Runtime floor: Node.js 22.12.0 or later
- Test framework: Vitest
- Protocol namespace: `protocol/v1`

The initial dependency boundary is documented in the [architecture specification](docs/superpowers/specs/2026-12-28-majik-pades-design.md).

## Scope

The planned baseline is ETSI EN 319 142-1 V1.3.1 (2026-11), with profile support delivered incrementally:

- PAdES B-B: baseline PDF signature.
- PAdES B-T: trusted signature timestamp.
- PAdES B-LT: embedded validation material.
- PAdES B-LTA: archival document timestamps.

Cross-platform compatibility is a release requirement. Adobe Acrobat/Reader, LibreOffice, and the European Commission DSS are initial interoperability targets. See the [platform interoperability strategy](docs/architecture/platform-interoperability.md) for the bidirectional product/version/profile/algorithm test matrix. Container compatibility and cryptographic-algorithm compatibility are measured separately.

## License

The repository license will be finalized before the first implementation release.
