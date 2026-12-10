# Canonical reviewable plans

Status: implemented only for schema validation, canonicalization and digest calculation. No operation execution, authorization, token access, output publication or audit writing is implemented.

## Interface

`signet plan validate [EXPECTED_DIGEST] [--json] < PLAN` reads one UTF-8 JSON plan from standard input, limited to 16,384 bytes. It writes no files and uses no network, token or credential store. It returns the common result envelope with warning `digest-not-authorization`; `validation` is `schema-only` and `execution_authorization` is `none`. The CLI result intentionally contains the digest but not the canonical plan text, so free-form plan identity or parameter strings are not echoed across the result boundary; the caller retains the submitted review artifact.

The library entry point is `CanonicalPlan::validate_text(text, expected_digest)`. It returns the canonical JSON string and lowercase SHA-256 digest or a typed `PlanError`. `CanonicalPlan` values can also be constructed in Rust and checked with `validate`; serializing them with `serde_json` uses the same canonical field order.

## Schema `1.0`

Every field is required. Unknown or duplicate object fields are rejected. The fixed object field order is lexicographic for this ASCII key set:

| Field | Rule |
| --- | --- |
| `certificate_sha256` | Lowercase 64-character hex public certificate fingerprint. Schema `1.0` requires it; operations without a certificate are outside this schema version. |
| `expected_side_effects` | Lexicographically sorted distinct values from `audit-record`, `network-access`, `read-input`, `token-use`, `write-output`; the array may be empty. |
| `expires_at_epoch` | Nonzero unsigned 32-bit Unix timestamp in UTC seconds. For example `1893553445` means 2030-01-02T03:04:05Z. Validation does not compare it with the current time. |
| `input_identity` | Non-empty canonical input identity, at most 256 UTF-8 bytes. It is a reference, not proof of a safe filesystem path. |
| `input_sha256` | Lowercase 64-character hex SHA-256 of the exact source bytes. Validation does not read or rehash those bytes. |
| `operation` | 1–64 lowercase ASCII letters/digits/hyphens, starting with a letter. Schema validation does not mean the operation is implemented. |
| `output_identity` | Non-empty canonical output identity, at most 256 UTF-8 bytes. It is a reference, not proof of a safe filesystem path or permission to write. |
| `parameters` | Array sorted by unique `name`; names are 1–64 lowercase ASCII letters/digits/`.`/`_`/`-`, starting with a letter. Values are strings, at most 256 UTF-8 bytes. Typed parameter values require a future schema version. |
| `policy_network` | `offline` or `online`. `online` is valid only when `network-access` is an expected side effect; `offline` is invalid with that side effect. |
| `policy_trust` | `required` or `unverified`. This records policy only; it is not a trust outcome. |
| `schema_version` | Exactly `1.0`. |

Text fields reject empty strings, Unicode control characters, line/paragraph separators and directional override/isolate characters. Ordinary Unicode, spaces and hyphenated path-like identity text are allowed.

## Canonicalization and digest

The canonical form is compact UTF-8 JSON produced by `serde_json` for the fixed typed schema. Object keys are fixed in the order above, integer values have one decimal representation, arrays retain their schema-required order and no floating-point values exist. This is an RFC 8785-compatible subset rather than a general-purpose canonical JSON implementation. Parsing may accept differently ordered object keys, whitespace or equivalent JSON string escapes, but the digest is always calculated over the canonical serialization. Unicode text is preserved as-is; no Unicode normalization is applied, so visually similar but differently encoded text has a different digest.

SHA-256 is calculated with the same audited `sha2` crate used by file fingerprinting. The digest is unkeyed tamper evidence. It does not authenticate a person, prevent same-user substitution, prove consent, authorize execution or establish trust.

Schema validation does not check expiry against the clock, reopen or hash source bytes, resolve input/output identities, check output collisions, verify a certificate or token, establish trust, write output or write an audit event. Because schema `1.0` defines no operation-specific parameter registry, validation binds parameter names/values without judging operation support; any future executor must reject unsupported operations, parameter names and values before use. An `audit-record` expected side effect is only a bound label in the plan; this command never claims an audit record was persisted.

## Synthetic test vector

Canonical UTF-8 JSON:

```json
{"certificate_sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","expected_side_effects":["read-input","token-use","write-output"],"expires_at_epoch":1893553445,"input_identity":"synthetic-input-文件 alpha","input_sha256":"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff","operation":"synthetic-sign","output_identity":"synthetic-output-文件 beta","parameters":[{"name":"profile","value":"synthetic-test"}],"policy_network":"offline","policy_trust":"unverified","schema_version":"1.0"}
```

SHA-256 over the UTF-8 bytes above, without the Markdown newline:

`b7e624e87b129892bedb0ac6d5101f47865f5eac5cfbab1527491049201b627e`

All hashes and identities are synthetic. The vector intentionally includes Unicode and spaces in identities.
