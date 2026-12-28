# ASN.1 Codec Spike Fixtures

Do not treat this fixture specification as evidence of a selected codec. The candidate must be executed and its test output recorded in docs/architecture/dependency-decisions.md.

The fixture corpus must include:

- Canonical DER primitive and constructed values, high-tag values and long-form lengths.
- DER AlgorithmIdentifiers for Ed25519 and ML-DSA, including required absent-parameter cases.
- CMS ContentInfo, SignedData, SignerInfo, certificate sets and signed-attribute vectors.
- Valid supported BER forms, including definite/indefinite lengths where permitted by decoder policy.
- Non-canonical DER encodings that must be rejected.
- Invalid and truncated OIDs, tags, lengths, integer encodings and nested structures.
- Excessive nesting, node count, input length and individual value length.
- Malformed indefinite-length encodings and truncated end-of-contents markers.
- Inputs designed to trigger length overflow, excessive allocation or parser-depth exhaustion.

For each vector, record expected DER bytes or expected rejection, candidate version, test output and resource-limit configuration. Cross-check positive CMS vectors with an independent ASN.1 implementation. The codec must not allocate based on unchecked attacker-controlled lengths.
