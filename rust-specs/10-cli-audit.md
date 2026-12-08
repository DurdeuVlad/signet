# 10 — CLI contracts, structured results and local audit

Status: **specified; schemas, policy and storage implementation pending**. Checklist [10](../checklists/10-cli-audit.md); shared [contract](00-system-contract.md), verification [01](01-pdf-verification.md), token [08](08-certificates.md).

## Objective

Provide a consistent human-readable PowerShell CLI and a documented machine interface with stable schemas and exit statuses. Optional local audit records identify the exact requested operation and durable outcome without recording PINs or document contents. Logs, plans and their hashes do not themselves prove human authorization.

## Interfaces

| Type | Proposed interface | Behavior |
| --- | --- | --- |
| Skill | `pfa-sign help cli-audit`; `skills/cli-audit/SKILL.md` | Show every command, JSON schema, exit code, common error, audit mode, privacy and recovery. |
| Eye | `pfa-sign audit preview --operation OP [--plan-out PLAN] [--json]` | Show synthetic event structure, configured destination, access controls, retention and whether audit is enabled; never write a log event, access PIN or call the token. |
| Execute | `pfa-sign audit execute --plan PLAN [--json]` | Apply an explicitly authorized local audit configuration change, if supported. Recording a real operation outcome occurs in the shared application service, not by accepting a caller's fabricated `success` event. |
| MCP | Audit/configuration tools, if enabled, call the same service; no arbitrary log injection, path writes or credential access. |

`--json` emits exactly one versioned JSON result object to stdout; diagnostics go to stderr and must never include secrets. Text output represents the same status, operation, reason codes and warnings in accessible language. Document any streaming batch interface separately. Inputs support Unicode paths and paths with spaces as separate arguments; no implicit shell evaluation. On Windows global `pfa-sign` remains usable for the existing Python commands until the Rust migration is deliberately installed.

## Shared result and exits

`ResultEnvelope` contains `schema_version`, stable `operation`, `status=success|invalid|indeterminate|blocked|unknown|failed`, typed `data`, `warnings[]`, and nullable `error={code,message,retryable}`. A retryable flag is false for an uncertain token operation until reconciliation. Do not embed raw provider errors, session handles, personal identity fields, document content, PINs or private keys.

Use the system contract's initial exit mapping: success/valid `0`; malformed arguments/input `2`; verified-invalid or unsigned document `3`; required trust unknown `4`; authorization/token unavailable `5`; operational failure or outcome unknown `6`. Define batch partial as `7`. Verification can report a completed operation whose result is invalid; the status/exit must express that distinction. `--help` is not a substitute for stable JSON field descriptions and versioning.

## Audit record and state

`signet-core::audit` owns event semantics and audit policy; `signet-platform::audit_store` owns OS file permissions, append/write and recovery; `signet-cli` and MCP serialize one common semantic event. Default mode is **off** until the user configures a local destination and retention. A successful signature receipt is returned even if optional audit is disabled, but it does not claim an audit record was persisted.

When enabled, event schema `1.0` includes an opaque event/operation ID, UTC timestamp, action, plan digest, input/output SHA-256 where relevant, public certificate fingerprint, terminal outcome and reason code. Displaying an input hash may expose equality or low-entropy document information; exclude paths, subjects and hashes from diagnostics shared externally by default. Audit directory must not default to a cloud-synced path; clearly identify the configured path and retention policy.

For mandatory-audit mode, verify journal availability and durably record intent before a consequential token operation. If final record publication fails after token use, return `unknown` with recovery information and do not retry. For optional-audit mode, explicitly report `audit=failed` in the receipt even if the operation completed. Never silently report audit success after write failure. Whether to enable mandatory mode, retention and sharing is user-owned configuration, not assumed authorization.

## Acceptance matrix

| ID | Scenario | Required outcome |
| --- | --- | --- |
| A01 | Equivalent human and JSON command | Same operation/status/reason; JSON schema validates and stderr is separate. |
| A02 | Invalid input, invalid signature, offline indeterminate, missing token, I/O failure | Distinct documented status and exit codes; no fabricated success. |
| A03 | Synthetic secret markers in PIN/error/document input | None appear in logs, stdout/stderr, plan or result. |
| A04 | Audit disabled, optional write failed, mandatory intent write failed | Disabled is explicit; optional failure appears in receipt; mandatory failure occurs before token use. |
| A05 | Crash after token call or output write but before final audit | Outcome `unknown`; no automatic duplicate signature; reconciliation points to durable artifacts. |
| A06 | Unicode paths, spaces, concurrent processes, full disk, read-only log | Deterministic errors, no overwritten files, parseable durable events. |
| A07 | Upgrade/rollback against synthetic credential and log files | Preserve existing credential target and user logs; no real PIN access. |

## Risk and rollback

Retention defaults beyond `off` and mandatory-vs-optional audit are not selected until user policy is known. A same-user process can read stored Windows credentials or alter local audit files; a local hash chain, if later added, must not be advertised as tamper-proof without an independently protected anchor. Roll back CLI/audit code without deleting user log files or credential entries. Sources: [Rust clap](https://docs.rs/clap/latest/clap/), [Microsoft Credential Manager](https://learn.microsoft.com/en-us/windows/win32/secauthn/credential-management), [MCP tool annotations are hints](https://blog.modelcontextprotocol.io/posts/2026-03-16-tool-annotations/).
