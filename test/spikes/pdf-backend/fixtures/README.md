# PDF Backend Spike Fixtures

Do not use these fixtures as evidence until a candidate backend has been run against them and the output is recorded in docs/architecture/dependency-decisions.md.

The fixture corpus must include:

- A minimal unsigned PDF with deterministic input bytes.
- A PDF with one existing signature and an independently validated signature value.
- A document with multiple incremental revisions and sequential signatures.
- Forms, annotations, AcroForm fields, field locks, DocMDP and FieldMDP permissions.
- Malformed xref tables, trailers, object streams, offset references and truncated files.
- Encrypted PDFs with documented encryption parameters.
- Oversized objects, deeply nested object graphs and deliberately invalid lengths.
- A signature dictionary with a known Contents placeholder capacity for overflow tests.

For every signed fixture, store the original file hash and the exact byte range covered by each prior revision. After an append, prove that every byte of every previous revision is unchanged. Record candidate package version, fixture hash, test output and limitations.

Do not commit confidential or licensed production PDFs. Prefer synthetic fixtures and public test vectors with clear redistribution rights.
