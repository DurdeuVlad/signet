# CLI result envelopes and exit codes

Status: implemented for the current `signet` CLI foundation. Canonical plan validation is implemented as schema-only validation; PDF signing placement preview is implemented only as non-executable plan-metadata inspection. Document preview is implemented only as bounded page-geometry inspection without rendering. Signing, verification, trust evaluation, token operations, plan execution, batch operations, audit records and MCP operation execution are not implemented. Static MCP discovery is documented in [MCP stdio discovery](mcp-discovery.md).

## Output contract

`--json` is accepted once anywhere in the argument list. JSON mode writes exactly one compact schema `1.0` object followed by one newline to stdout; human diagnostics are not mixed into that stream. Human mode writes successful results to stdout and failures to stderr. The two modes carry the same operation, status, warnings and error reason for the same invocation.

`signet mcp serve --stdio` is the one exception to this envelope contract: it is a protocol server, writes only newline-delimited MCP JSON-RPC frames to stdout, and does not emit a CLI result envelope for valid MCP requests.

If writing the result itself fails, the CLI cannot guarantee that a complete envelope reached its original destination. It makes a best-effort human diagnostic on stderr with `operation=cli`, `status=failed`, `reason=io-failure` and exits 6 rather than panicking or reporting the original outcome.

Results do not echo input paths or file contents and must not contain PINs, private keys, identity attribute values, raw provider errors, session handles or secrets. `src/output_safety.rs` centralizes the output boundary: operation, warning and reason identifiers must be registered closed schema tokens; diagnostics are static bounded ASCII messages; warning output is capped at eight entries; malformed values are replaced with static redacted placeholders rather than emitted. Exact-match secret scrubbing is not the primary control because transformed or partial copies can evade it.

`plan-validate` deliberately does not echo the canonical plan object in its result. The submitted plan remains the review artifact already held by the caller; the result returns its digest, `validation=schema-only` and `execution_authorization=none`. This prevents free-form identity or parameter text from crossing the output boundary. `pdf-sign-preview` has a narrower intentional disclosure: it reports the source digest, certificate fingerprint and destination `output_identity` required for review, but not the free-form `input_identity` or raw parameter text. `serde`/`serde_json` owns dynamic string encoding and JSON parsing. Dynamic result strings are revalidated at the renderer: SHA-256 values must be fixed lowercase hexadecimal, identity IDs must have the fixed opaque shape, machine tokens must use the bounded machine alphabet, and identity display names/display text may not contain control, line/paragraph-separator or bidirectional-control characters. `pdf-inspect` field names, subfilters and signing times are additionally capped at 512 display characters and unsafe values are replaced with `[redacted]`; field output is capped at the parser's 1,024 indirect-object bound and `/ByteRange` output at 64 numbers. Agent-visible identity names, explicitly requested doctor network targets and the preview destination are intentional disclosures, not secrets; unapproved catalog fields are never serialized.

## Envelope schema `1.0`

| Field | Type | Meaning |
| --- | --- | --- |
| `schema_version` | string | Always `"1.0"` for this schema. |
| `operation` | string | Stable operation: `help`, `version`, `inspect-path`, `file-hash`, `pdf-parse-check`, `pdf-inspect`, `document-preview`, `pdf-sign-preview`, `identity-list`, `identity-setup`, `doctor-preview`, `plan-validate`, or `cli` when no valid operation could be selected. |
| `status` | string | One of `success`, `invalid`, `indeterminate`, `blocked`, `unknown`, `failed`. |
| `data` | object | Operation-specific typed data; empty for failures except that `pdf-inspect` retains bounded input fingerprint metadata when a typed PDF parse failure occurs after a complete bounded read. |
| `warnings` | array of strings | Machine-stable warning identifiers. |
| `error` | null or object | `code`, safe `message`, and boolean `retryable`. Current outcomes are not retryable. |

Current success data shapes are:

- `help`: `{ "usage": string, "detail": string }`; the detail states that signing, verification, vault fields and token links are not implemented.
- `version`: `{ "version": string }`.
- `inspect-path`: `{ "access": "read-only", "contents_read": false }`, with warning `physical-locality-and-os-network-unverified`.
- `file-hash`: `{ "sha256": string, "byte_length": number, "limit_bytes": 67108864 }`, with warnings `physical-locality-and-os-network-unverified` and `pdf-validation-not-performed`.
- `pdf-parse-check`: `{ "parseable": true, "byte_length": number, "limit_bytes": 67108864 }`, with warnings `physical-locality-and-os-network-unverified`, `pdf-structure-only-not-validation` and `signature-validation-and-trust-not-performed`.
- `pdf-inspect`: `{ "sha256": lowercase-hex, "byte_length": number, "limit_bytes": 67108864, "pdf_state": "parseable", "signature_state": "unsigned"|"empty-signature-fields"|"filled-signature-fields"|"indeterminate", "signature_fields": [ { "name": string|null, "filled": boolean, "byte_range": number[]|null, "subfilter": string|null, "signing_time": string|null } ] }`, with the same warnings as `pdf-parse-check`. For a typed PDF parse failure after the bounded read, `pdf_state` is `malformed`, `encrypted` or `unsupported`, `signature_state` is `not-established`, `signature_fields` is `null`, `error` is non-null, and the SHA-256/byte-length metadata remains present. Boundary or input-read failures before a complete bounded read have empty `data`.
- `identity-list`: `{ "identities": [ { "id": string, "name": string } ] }`, with warning `catalog-hints-not-authorization`.
- `identity-setup`: `{}` on successful completion or user-initiated exit. The private console prompts are not part of the machine-readable result stream.
- `doctor-preview`: `{ "checks_run": false, "network_mode": "offline-default", "network_contact": false, "network_authorization": string, "token_access": false, "token_login": false, "browser_launch": false, "persistent_write": false, "checks": [ { "id": string, "kind": "local"|"network", "state": "proposed-not-run", "readiness": "indeterminate", "description": string, "data_sent": string, "target": string, "side_effects": string } ] }`.
- `identity-list` entries contain only approved display names and opaque IDs; no attributes, token links, PIN status, values, catalog path, generation or vault metadata are exposed.
- `plan-validate`: `{ "digest": lowercase-hex, "execution_authorization": "none", "validation": "schema-only" }`, with warning `digest-not-authorization`. The digest is tamper evidence only, never authorization. See [canonical plans](canonical-plans.md).
- `document-preview`: `{ "sha256": lowercase-hex, "page": number, "page_count": number, "crop_box_millionths": [number,number,number,number], "rotate_degrees_clockwise": number, "user_unit_millionths": number, "coordinate_space": string, "placement_rect_millionths": null or [number,number,number,number], "rendering": "not-performed", "plan_status": "not-created", "preview_not_signed": true, "token_access": false, "network_access": false, "persistent_write": false }`. See [document page geometry preview](document-preview.md).
- `pdf-sign-preview`: `{ "input_sha256": string, "output_identity": string, "certificate_sha256": string, "placement": null or object, "validation": "plan-metadata-only", "plan_executable": false, "preview_not_signed": true, "preview_file_read": false, "preview_token_access": false, "preview_network_access": false, "preview_persistent_write": false }`. Visible placement contains `page`, `declared_page_count`, exact integer `rect_millionths` `[x,y,width,height]`, coordinate orientation/unit and `rotation_transform="not-evaluated"`. See [PDF signing placement preview](pdf-sign-preview.md).

Human output uses `key=value` lines with the same schema version, operation, status, data fields, warnings, reason code, safe message and retryable value. Failure output omits success-only data fields except for the documented `pdf-inspect` bounded fingerprint/parse-state data. Identity entries use one-based keys `identity.N.id` and `identity.N.name`; names cannot contain control characters, so one entry remains on one line. `pdf-inspect` emits `signature_fields` as one compact JSON array value so decoded field text cannot inject additional human-output lines.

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
- `file-hash` has the same boundary mapping. An input over 67108864 bytes, including growth over that limit before the final check, is `status=invalid`, exit 2, with `input-exceeds-64-mib`; metadata or read failures are `status=failed`, exit 6; observed size/count inconsistency uses `input-changed-while-reading` with the same failed outcome.
- `pdf-parse-check` uses the writer-excluding boundary through its public parse path. Malformed or truncated PDFs use `pdf-malformed` with `status=invalid`, exit 2. Unsupported versions or structures use `pdf-unsupported` with the same outcome. Encrypted input, including empty-password encryption, is blocked with `pdf-encrypted-unsupported`, `status=blocked`, exit 3. Resource excess uses `input-exceeds-64-mib`, `pdf-decompressed-limit-exceeded` or `pdf-parser-limit-exceeded` with `status=invalid`, exit 2. Input read failures are `status=failed`, exit 6.
- `pdf-inspect` uses the same writer-excluding boundary, input limit, parser mapping and exits as `pdf-parse-check`. A successful parse inspection is exit 0 even when the signature-field inventory itself is `indeterminate`; this is an inspection state, not a validation verdict. Typed parser failures after the bounded read retain SHA-256, byte length, `pdf_state`, `signature_state=not-established` and `signature_fields=null` in `data`; boundary or input-read failures before that point return empty `data` as usual.
- `plan-validate` success is `status=success`, exit 0. It means only that schema validation and any requested digest comparison succeeded. Malformed JSON, oversized input, unknown schema/fields, invalid values and digest mismatch are `status=invalid`, exit 2. Standard-input or result-output I/O failure is `status=failed`, exit 6.
- `document-preview` success is `status=success`, exit 0 and means only bounded metadata inspection of the selected page. Invalid page/rectangle/geometry and malformed or unsupported PDFs are `status=invalid`, exit 2 with the typed reason; encrypted input remains blocked, exit 3; input/read failures are failed, exit 6. No rendering, artifact write, token access or network access occurs.
- `pdf-sign-preview` success is `status=success`, exit 0 and means only bounded metadata validation of a canonical `pdf-sign` plan. Unsupported operations and invalid placement use `status=invalid`, exit 2. The command rejects artifact flags, opens no application-selected file, performs no token/certificate/credential/network access and writes no persistent artifact.
- `identity-list` success is `status=success`, exit 0. A missing catalog currently means an empty catalog. Malformed, inconsistent, oversized or inaccessible catalog data is `catalog-unavailable` or `catalog-io-failure`, `status=failed`, exit 6; no partial entries are returned.
- `doctor-preview` always succeeds as a static preview when arguments are valid. It never runs checks, contacts targets, accesses a token, launches a browser or writes persistently. `--offline` is accepted but does not change behavior. Unknown/duplicate checks or flags, more than eight targets, duplicate targets, credentials/query/fragment/backslash/whitespace/non-ASCII/overlong targets, and empty, zero, nonnumeric, multiple-colon or out-of-range ports are invalid, exit 2.

- `identity-setup` success or user-initiated quit is `status=success`, exit 0. Noninteractive standard input or missing console input is `private-console-unavailable`, `status=failed`, exit 6. Lock contention is `catalog-busy`, `status=blocked`, exit 3. Catalog publication failure is `catalog-write-unknown`, `status=unknown`, exit 6. Validation and duplicate-name errors are normally resolved inside the interactive flow; if they escape it they are invalid input, exit 2.

`file-hash` reads at most 64 MiB of ordinary input bytes and does not parse or validate PDF structure. `pdf-parse-check` is structural only and is not validation; see [PDF parse-check](pdf-parse-check.md). `pdf-inspect` adds a same-byte fingerprint and conservative AcroForm signature-field inventory without byte-range validation, cryptographic verification, certificate trust, revocation or modification analysis; see [PDF inspect](pdf-inspect.md). `document-preview` reports bounded page geometry and optional placement without rendering; see [document page geometry preview](document-preview.md). No production command currently performs signature verification, trust evaluation, token authorization, file-content writes, output publication, plan execution, batch processing, audit/log writing or MCP operation execution; consequently there is no production audit/log surface to redact. The file-publication and batch-journal implementations are internal primitives, not production CLI or MCP operations. `plan-validate` and `pdf-sign-preview` read only their standard input and never execute the reviewed operation. The invalid-signature, indeterminate-trust, missing-token, unknown and batch-partial outcomes are therefore exercised only as typed synthetic `ResultEnvelope` values. Result-write failure is a real `io-failure` path. Other inspection host/filesystem failures remain conservatively classified as boundary `blocked` or operational `failed` outcomes until future operations define finer file-I/O semantics.