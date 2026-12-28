# Platform Interoperability Strategy

## Objective

MajikPAdES is intended to produce standards-conforming PDF signatures that work across commonly used PDF signing and validation applications, not only within Majik's own implementation. Cross-platform interoperability is a design and release requirement.

Compatibility must be measured by product version, operating system, PAdES level, PDF version, cryptographic algorithm, and workflow. Standards conformance is necessary, but it does not prove every application supports every algorithm or optional PAdES feature.

Initial end-user targets are Adobe Acrobat/Reader and LibreOffice. The European Commission Digital Signature Service (DSS) is an independent, ETSI-oriented reference implementation and validator.

## Separate compatibility dimensions

Each result must identify which capability was tested:

1. **Create:** target application creates a PDF signature that MajikPAdES can parse and validate.
2. **Validate:** target application opens and validates a Majik-generated PDF.
3. **Augment:** allowed later changes, timestamps, or validation material preserve the original signed revision and produce a valid later revision.
4. **Sequential signing:** a later signer can add a new signature while earlier signatures remain verifiable.
5. **Trust evaluation:** certificate paths, TSA chains, and revocation are evaluated under the application's configured trust policy.
6. **Display:** signature status, signer identity, certificate details, and appearance are presented correctly.

A pass in one dimension must not be generalized to the others. In particular, opening a PDF or recognizing its PAdES SubFilter does not prove that its cryptographic algorithm can be verified.

## Initial target applications and reference validator

| Platform | Intended role | Officially documented basis | Required MajikPAdES test |
|---|---|---|---|
| Adobe Acrobat / Acrobat Reader desktop | Create and validate | Adobe documents `ETSI.CAdES.detached` as a supported format. Its Acrobat/Reader SDK exposes a PAdES signing/verification capability and requires the `ETSI.CAdES.detached` format. | Test Majik-created signatures in Reader and Pro/Standard; test Acrobat-created signatures in MajikPAdES. Pin product edition, build, OS, algorithm, and profile. |
| LibreOffice 26.2 and later supported stable releases | Create and validate | LibreOffice 26.2 help states that PDF signatures are PAdES and its signature UI lists and validates document signatures. | Test PDF export/signing from Writer, Calc, Impress, and Draw where applicable; test Majik-generated PDFs in LibreOffice and LibreOffice-generated PDFs in MajikPAdES. |
| European Commission Digital Signature Service (DSS) 6.5.1 | Independent interoperability/reference validator | DSS documents PAdES creation and validation and ETSI compliance. Its 6.5.1 documentation currently cites ETSI EN 319 142-1 V1.2.1 (2024-01), not our target V1.3.1 (2026-11). | Pin DSS 6.5.1 for repeatable interoperability tests, but do not use it as the sole evidence of V1.3.1 conformance. Add a validator/test suite that implements the exact target edition. DSS is a reference service, not a desktop PDF reader. |

Official documentation used to establish these targets:
- Adobe Acrobat Desktop Digital Signatures — [Supported Standards](https://www.adobe.com/devnet-docs/acrobatetk/tools/DigSigDC/standards.html).
- Adobe Acrobat SDK — [Digital Signatures / PubSec API](https://opensource.adobe.com/dc-acrobat-sdk-docs/acrobatsdk/apireference/Digital_Signatures/PubSec.html).
- Adobe — [Acrobat PAdES support FAQ](https://helpx.adobe.com/acrobat/faq.html).
- LibreOffice 26.2 — [Digital Signatures](https://help.libreoffice.org/latest/en-GB/text/shared/01/digitalsignatures.html).
- European Commission — [Digital Signature Service 6.5.1 documentation](https://ec.europa.eu/digital-building-blocks/DSS/webapp-demo/doc/dss-documentation.html). Its references table currently lists PAdES Part 1 V1.2.1 (2024-01); use it as an additional interoperability oracle, not as proof of target V1.3.1 conformance.
- ETSI — [EN 319 142-1 V1.3.1 (2026-11)](https://www.etsi.org/deliver/etsi_en/319100_319199/31914201/01.03.01_60/en_31914201v010301p.pdf).

Additional applications such as Foxit PDF Reader/Editor and PDF-XChange Editor may be secondary targets. Their inclusion in a candidate list is not a compatibility claim; add them only with pinned versions and real test evidence.

## Format requirements for broad interoperability

- Use the standard PDF signature dictionary and `/SubFilter /ETSI.CAdES.detached` for baseline PAdES output.
- Put DER-encoded CMS/CAdES SignedData in `/Contents` and calculate ByteRange over the intended signed revision, with no gaps or overlap beyond the signature Contents reservation.
- Follow the exact attributes, certificate binding, timestamp, DSS, VRI, and document timestamp requirements of the selected ETSI edition.
- Preserve all earlier signed bytes. Use incremental updates for later signatures and evidence additions.
- Enforce exactly one CMS `SignerInfo` per PDF signature. Multiple signers use separate PDF signatures/revisions.
- Test PDF 1.7 and PDF 2.0 where applicable.
- Do not use proprietary OIDs, non-standard algorithm parameters, custom PDF keys, private SubFilters, or product-specific shortcuts.

ETSI EN 319 142-1 V1.3.1 recommends `ETSI.CAdES.detached` for maximum interoperability across PDF versions. Adobe documents support for that format, while LibreOffice documents PAdES signatures for PDF. Those facts justify the initial format choice; they do not establish that a given application implements the target EN 319 142-1 V1.3.1 edition or supports every PAdES level and algorithm. They do not replace version-specific product tests.

## Algorithm compatibility is independent

Recognition of a PDF signature container does not prove that an application supports every CMS signature algorithm carried inside it.

For each algorithm made available by the Majik Key ∩ Majik Signature capability resolver, record:

- Majik Key identifier and lifecycle status;
- CMS signature AlgorithmIdentifier OID and exact parameters;
- digest algorithm and signature semantics;
- X.509 SubjectPublicKeyInfo and certificate support;
- PAdES / ETSI TS 119 312 eligibility;
- whether the target application can parse the algorithm and certificate;
- whether it validates a real signature, not only the PDF container;
- exact application build and validation result.

Run this matrix separately for every stable Majik Key signing algorithm that passes all CMS/X.509 and ETSI gates. Experimental algorithms require explicit opt-in and separate evidence.

Do not add an algorithm outside Majik Key merely to satisfy an application's preferences. Do not silently fall back to another algorithm. If an application accepts the PAdES structure but cannot verify a particular Majik algorithm, record an algorithm-specific limitation. If none of the currently eligible Majik Key algorithms is accepted by a target application, report that result honestly and keep a broad compatibility claim gated.

## Profile-by-platform testing

Test B-B, B-T, B-LT, and B-LTA separately. Do not infer B-T, B-LT, or B-LTA support from B-B support.

| Test dimension | B-B | B-T | B-LT | B-LTA |
|---|---|---|---|---|
| PDF signature dictionary and ByteRange | Required | Required | Required | Required |
| CMS/CAdES signed attributes and certificate | Required | Required | Required | Required |
| Validated signature timestamp | — | Required | Required | Required |
| DSS / long-term validation material | As permitted by profile | As required by profile | Required | Required |
| Archival document timestamp protection | — | — | — | Required |
| Product validation and status display | Test | Test | Test | Test |
| Sequential signatures and incremental updates | Test | Test | Test | Test |

Test both directions for each claimed profile/algorithm combination:

- MajikPAdES-created PDF → target application validates.
- Target application-created PDF → MajikPAdES validates.

Also test sequential signatures, allowed incremental updates, trust configuration, revocation evidence, timestamps, DSS/VRI, and offline availability of embedded evidence where applicable.

## Test corpus and reproducibility

The test corpus must include:
- B-B, B-T, B-LT, and B-LTA fixtures;
- PDF 1.7 and PDF 2.0;
- multiple sequential signatures;
- certified PDFs with DocMDP/FieldMDP restrictions;
- forms, annotations, and incremental saves;
- valid, expired, revoked, untrusted, and indeterminate certificate/timestamp cases;
- malformed ByteRange and malformed/truncated CMS cases;
- each supported Majik Key signing algorithm independently.

Every test record must capture:
- product name, edition, exact version/build, and OS;
- PDF version and relevant document features;
- ETSI edition and PAdES level;
- SubFilter, signature OID/parameters, and digest;
- certificate profile, chain, TSA, revocation evidence, and trust configuration;
- operation direction (create or validate);
- outcome, fixture/test-case ID, and reproducible evidence.

Distinguish cryptographic validity, PAdES conformance, certificate trust, revocation, timestamp validity, and post-signature modification status. A warning caused by an unknown trust anchor is not automatically a broken signature; a green UI under a locally trusted root is not universal trust evidence.

## Release gate

Before claiming broad compatibility:

1. Each advertised profile passes its ETSI conformance tests for the named edition.
2. Each supported Majik algorithm has separate CMS/X.509/PAdES vectors and independent verification evidence.
3. Adobe Acrobat/Reader and LibreOffice have at least one tested version/build and OS recorded for every advertised profile/algorithm combination claimed as supported.
4. DSS or an equivalent ETSI-focused independent validator is included as an additional reference; at least one independent conformance validator/test suite must cover the exact target ETSI EN 319 142-1 V1.3.1 edition.
5. Both creation and validation directions are tested.
6. Sequential signatures and incremental revisions are verified.
7. Unsupported application/profile/algorithm combinations are documented.

Compatibility claims must name the product edition, version/build, OS, PDF version, profile, algorithm OID/parameters, operation direction, and result. Do not claim “compatible with Adobe”, “compatible with LibreOffice”, or “works with most PDF platforms” from SubFilter recognition, one algorithm, one direction, one validator, or a Majik-only round trip.
