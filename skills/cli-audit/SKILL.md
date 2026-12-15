---
name: cli-audit
description: Use the signet CLI's structured results correctly — envelope shape, exit codes, warnings, redaction and audit-related privacy boundaries. Use when invoking signet commands, parsing output, handling failures, or deciding what a result does and does not prove.
---

# CLI results and audit boundaries with signet

Every signet command emits exactly one versioned result — JSON with `--json`,
`key=value` text otherwise — describing the same operation, status, reason
codes and warnings in both forms. Result output goes to stdout; diagnostics go
to stderr. Neither ever contains a PIN, private key, document content or raw
provider error.

A result **reports** what happened; it never proves human authorization, legal
validity or filing acceptance. Plan digests, receipts and hashes are integrity
evidence, not consent.

## The result envelope

```json
{"schema_version":"1.0","operation":"file-hash","status":"success",
 "data":{...},"warnings":["..."],"error":null}
```

- `status`: `success` | `invalid` | `indeterminate` | `blocked` | `unknown` | `failed`
- `error`: null on success, otherwise `{code, message, retryable}` — `code` is
  the stable machine token (e.g. `invalid-plan`, `path-not-found`), `message`
  is accessible human language, `retryable` is false for any uncertain
  token-operation outcome.
- `warnings`: machine strings naming what the result does **not** establish —
  read them before relying on any output. Example: `file hash` carries
  `pdf-validation-not-performed` because hashing is not validation.
- Text mode emits the same content as `key=value` lines with repeated
  `warning=` entries.

## Exit codes observed (synthetic fixtures, this build)

| exit | meaning | example producing it |
| --- | --- | --- |
| 0 | success | `file hash note.txt` → status `success` |
| 2 | malformed input or arguments | `pdf parse-check broken.pdf` → `invalid`/`pdf-unsupported`; `plan validate` with garbage → `invalid`/`invalid-plan` |
| 3 | verified-invalid or unsigned document; path blocked | `pdf verify-integrity unsigned.pdf` → `invalid`/`invalid-signature`; `pdf parse-check missing.pdf` → `blocked`/`path-not-found` |
| 6 | operational failure or unsupported environment | `token list` without a fixture → `failed`/`live-token-discovery-unsupported` |

Exit codes 4 (required trust unknown), 5 (authorization/token unavailable) and
7 (batch partial) are specified for trust, token and batch flows; the
trust-producing verification paths depend on explicit anchor fixtures not
exercised in this evidence pass. Treat the table, not the specification text,
as the observed contract.

## Commands (inspect, preview and validation interfaces)

```
signet inspect-path [--json] PATH          — open read-only without reading contents
signet file hash [--json] PATH             — SHA-256 + byte length, bounded input; not validation
signet pdf parse-check [--json] PATH       — bounded structural parsing only
signet pdf inspect [--json] PATH           — unauthenticated signature-field metadata
signet pdf verify-integrity [--json] PATH [--trust-anchor F]... [--crl F]... [--ocsp F]... [--online]
signet document preview [--json] PATH --page N [--rect X,Y,W,H] [--preview-out IMAGE]
signet pdf-sign preview [--json] INPUT --output PATH --certificate SHA256
signet batch preview [--json] < MANIFEST   — validate manifest, hash declared inputs only
signet token list [--fixture PATH] [--json] — synthetic fixture discovery only; no live token
signet identity list [--json]              — public catalog only
signet doctor preview [--json]             — lists proposed diagnostics; runs none
signet plan validate [EXPECTED_DIGEST] [--json] < PLAN — checks a plan; never authorizes
signet mcp serve --stdio                   — MCP adapter, see the mcp skill surface
```

Shared rules: paths with spaces and Unicode are single arguments (no shell
evaluation); previews perform no token, network or write activity unless the
specific output above says otherwise; `plan validate` checking a digest never
authorizes execution.

## Failure and recovery behavior

- `invalid` means the input or arguments failed validation — fix the input,
  not the command. Nothing was written and no token was touched.
- `blocked` means a boundary refused the operation (missing path, device
  namespace, scope violation). Check the path identity.
- `failed`/`unknown` after a possibly-started operation is never retried
  automatically by signet; a token operation whose outcome is uncertain stays
  `retryable:false` until reconciled manually.
- No command overwrites an existing output. Collision is an error, not a
  prompt.

## Privacy and audit boundaries

- Local audit recording is **not implemented** in this build: there is no
  audit log destination, retention or journal. Do not infer records exist.
- Persistent audit, when implemented, will be opt-in configuration, never
  default-on, and will record operation identity and outcomes — never PINs,
  document contents or identity-field values.
- Diagnostics on stderr carry no secrets; if you ever observe a PIN-shaped or
  key-shaped value in any output, treat it as a security defect.

## Unsupported operations in this build

Signing execution, live token discovery and login, timestamp authority
contact, encryption/decryption, CMS/XML signing, batch execution, audit
recording, and renewal provider contact are all **not implemented** or
fixture-only. Commands that reach these paths fail closed with an explicit
`unsupported`-family reason rather than fabricating success.

## Verified example (synthetic fixture, this build)

```
> signet file hash --json note.txt        (note.txt: 42 synthetic bytes)
exit 0, stderr empty
{"schema_version":"1.0","operation":"file-hash","status":"success",
 "data":{"sha256":"aaf3c5cf…","byte_length":42,"limit_bytes":67108864},
 "warnings":["physical-locality-and-os-network-unverified",
             "pdf-validation-not-performed"],"error":null}

> signet pdf parse-check --json broken.pdf   (truncated corrupt bytes)
exit 2
{"…","status":"invalid","error":{"code":"pdf-unsupported",…}}
```

The hash value depends only on the fixture bytes; recompute it with any SHA-256
tool to confirm the interface is honest pass-through reporting.
