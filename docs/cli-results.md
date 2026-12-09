# CLI result envelopes and exit codes

Status: implemented for the current `signet` CLI foundation. Signing, verification, trust evaluation, token operations, batch operations, audit records and MCP are not implemented.

## Output contract

`--json` is accepted once anywhere in the argument list. JSON mode writes exactly one compact schema `1.0` object followed by one newline to stdout; human diagnostics are not mixed into that stream. Human mode writes successful results to stdout and failures to stderr. The two modes carry the same operation, status, warnings and error reason for the same invocation.

If writing the result itself fails, the CLI cannot guarantee that a complete envelope reached its original destination. It makes a best-effort human diagnostic on stderr with `operation=cli`, `status=failed`, `reason=io-failure` and exits 6 rather than panicking or reporting the original outcome.

Results do not echo input paths or file contents and must not contain PINs, private keys, identity fields, raw provider errors, session handles or secrets. Current messages are static, ASCII and non-control text. The dependency-free JSON writer is restricted to that controlled text and rejects other control or non-ASCII text by assertion; dynamic strings or JSON input require the planned `serde`/`serde_json` boundary rather than an ad hoc extension.

## Envelope schema `1.0`

| Field | Type | Meaning |
| --- | --- | --- |
| `schema_version` | string | Always `"1.0"` for this schema. |
| `operation` | string | Stable operation: `help`, `version`, `inspect-path`, `file-hash`, or `cli` when no valid operation could be selected. |
| `status` | string | One of `success`, `invalid`, `indeterminate`, `blocked`, `unknown`, `failed`. |
| `data` | object | Operation-specific typed data; empty for failures. |
| `warnings` | array of strings | Machine-stable warning identifiers. |
| `error` | null or object | `code`, safe `message`, and boolean `retryable`. Current outcomes are not retryable. |

Current success data shapes are:

- `help`: `{ "usage": string, "detail": string }`; the detail states that signing, verification and identity features are not implemented.
- `version`: `{ "version": string }`.
- `inspect-path`: `{ "access": "read-only", "contents_read": false }`, with warning `physical-locality-and-os-network-unverified`.
- `file-hash`: `{ "sha256": string, "byte_length": number, "limit_bytes": 67108864 }`, with warnings `physical-locality-and-os-network-unverified` and `pdf-validation-not-performed`.

Human output uses `key=value` lines with the same schema version, operation, status, data fields, warnings, reason code, safe message and retryable value. Failure output omits success-only data fields.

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
- `file-hash` has the same boundary mapping. An input over 67108864 bytes, including growth over that limit before the final check, is `status=invalid`, exit 2, with `input-exceeds-size-limit`; metadata, seek, read or other observed size-change failures are `status=failed`, exit 6.

`file-hash` reads at most 64 MiB of ordinary input bytes and does not parse or validate PDF structure. No production command currently performs signature verification, trust evaluation, token authorization, writes or batch processing. The invalid-signature, indeterminate-trust, missing-token, unknown and batch-partial outcomes are therefore exercised only as typed synthetic `ResultEnvelope` values. Result-write failure is a real `io-failure` path. Other inspection host/filesystem failures remain conservatively classified as boundary `blocked` or operational `failed` outcomes until future operations define finer file-I/O semantics.
