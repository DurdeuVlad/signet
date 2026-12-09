# CLI result envelopes and exit codes

Status: implemented for the current `signet` CLI foundation. Signing, verification, trust evaluation, token operations, batch operations, audit records and MCP are not implemented.

## Output contract

`--json` is accepted once anywhere in the argument list. JSON mode writes exactly one compact schema `1.0` object followed by one newline to stdout; human diagnostics are not mixed into that stream. Human mode writes successful results to stdout and failures to stderr. The two modes carry the same operation, status, warnings and error reason for the same invocation.

If writing the result itself fails, the CLI cannot guarantee that a complete envelope reached its original destination. It makes a best-effort human diagnostic on stderr with `operation=cli`, `status=failed`, `reason=io-failure` and exits 6 rather than panicking or reporting the original outcome.

Results do not echo input paths or file contents and must not contain PINs, private keys, identity fields, raw provider errors, session handles or secrets. Error messages remain static, ASCII and non-control text. `serde`/`serde_json` owns dynamic string encoding and JSON parsing; identity display names are the only dynamic result strings currently implemented and are validated to exclude control and bidirectional-control characters before reaching the catalog.

## Envelope schema `1.0`

| Field | Type | Meaning |
| --- | --- | --- |
| `schema_version` | string | Always `"1.0"` for this schema. |
| `operation` | string | Stable operation: `help`, `version`, `inspect-path`, `identity-list`, `identity-setup`, or `cli` when no valid operation could be selected. |
| `status` | string | One of `success`, `invalid`, `indeterminate`, `blocked`, `unknown`, `failed`. |
| `data` | object | Operation-specific typed data; empty for failures. |
| `warnings` | array of strings | Machine-stable warning identifiers. |
| `error` | null or object | `code`, safe `message`, and boolean `retryable`. Current outcomes are not retryable. |

Current success data shapes are:

- `help`: `{ "usage": string, "detail": string }`; the detail states that signing, verification, vault fields and token links are not implemented.
- `version`: `{ "version": string }`.
- `inspect-path`: `{ "access": "read-only", "contents_read": false }`, with warning `physical-locality-and-os-network-unverified`.
- `identity-list`: `{ "identities": [ { "id": string, "name": string } ] }`, with warning `catalog-hints-not-authorization`. The entries contain only approved display names and opaque IDs; no attributes, token links, PIN status, values, catalog path, generation or vault metadata are exposed.
- `identity-setup`: `{}` on successful completion or user-initiated exit. The private console prompts are not part of the machine-readable result stream.

Human output uses `key=value` lines with the same schema version, operation, status, data fields, warnings, reason code, safe message and retryable value. Failure output omits success-only data fields. Identity entries use one-based keys `identity.N.id` and `identity.N.name`; names cannot contain control characters, so one entry remains on one line.

## Status, reason and exit taxonomy

Exit status is scenario-based: it is not derivable from `status` alone. For example, malformed input and a completed invalid verification both use `status=invalid`, but they have different reasons and exits. Conversely, different scenarios can share an exit code.

| Scenario | Canonical reason | Status | Exit |
| --- | --- | --- | --- |
| Successful operation or valid result | none | `success` | 0 |
| Malformed arguments or invalid input | `invalid-input` | `invalid` | 2 |
| Completed verification is invalid or document is unsigned | `invalid-signature` | `invalid` | 3 |
| Operation blocked by policy or boundary validation | `operation-blocked` | `blocked` | 3 |
| Required trust evidence is unavailable | `indeterminate-trust` | `indeterminate` | 4 |
| Required authorization or token is unavailable | `missing-token` | `blocked` | 5 |
| Input/output operation failed | `io-failure` | `failed` | 6 |
| Operation failed before producing a result | `operational-failure` | `failed` | 6 |
| Operation outcome is unknown | `outcome-unknown` | `unknown` | 6 |
| Batch completed partially | `batch-partial` | `failed` | 7 |

The canonical reasons above name outcome families. Commands may use a more specific stable reason in the same family; for example CLI parsing uses `invalid-arguments`, while `inspect-path` preserves boundary reasons such as `absolute-drive-path-required` or `reparse-point`. The semantic family determines status and exit.

## Current production mapping

- `help` and `version` are successful operations and exit 0.
- Unsupported commands, extra arguments, duplicate `--json`, missing arguments and flag-shaped paths are invalid requests: `status=invalid`, `error.code=invalid-arguments`, exit 2. `verify` is therefore rejected as unsupported; Signet does not fabricate a signature outcome.
- `inspect-path` success is `status=success`, exit 0.
- `inspect-path` malformed input is `status=invalid`, exit 2, with the boundary reason.
- `inspect-path` policy- or boundary-blocked input is `status=blocked`, exit 3, with the boundary reason.
- `inspect-path` unsupported host or filesystem behavior is `status=failed`, exit 6, with the boundary reason.
- `identity-list` success is `status=success`, exit 0. A missing catalog currently means an empty catalog. Malformed, inconsistent, oversized or inaccessible catalog data is `catalog-unavailable` or `catalog-io-failure`, `status=failed`, exit 6; no partial entries are returned.
- `identity-setup` success or user-initiated quit is `status=success`, exit 0. Noninteractive standard input or missing console input is `private-console-unavailable`, `status=failed`, exit 6. Lock contention is `catalog-busy`, `status=blocked`, exit 3. Catalog publication failure is `catalog-write-unknown`, `status=unknown`, exit 6. Validation and duplicate-name errors are normally resolved inside the interactive flow; if they escape it they are invalid input, exit 2.

No production command currently performs signature verification, trust evaluation, token authorization, content reads/writes or batch processing. The invalid-signature, indeterminate-trust, missing-token, unknown and batch-partial outcomes are therefore exercised only as typed synthetic `ResultEnvelope` values. Result-write failure is a real `io-failure` path. Other inspection host/filesystem failures remain conservatively classified as boundary `blocked` or operational `failed` outcomes until content-reading operations define finer file-I/O semantics.
