---
name: batch
description: Validate batch operation manifests with the signet CLI batch preview — strict schema, input digest verification and honest readiness without any execution. Use when preparing or reviewing batch signing manifests, or interpreting batch preview output.
---

# Batch operations with signet

`batch preview` validates an explicit JSON manifest from stdin and reads only
the declared input bytes for bounded hashing. It performs **no** signing,
token, network, output-writing or journaling activity — preview is inspection,
never execution or authorization. Batch execution is not implemented in this
build; `execution_authorization` in every successful preview is `none`.

## Command

```
signet batch preview [--json] < MANIFEST
```

The manifest is strict JSON (`deny_unknown_fields` — unknown keys reject):

```json
{"schema_version": "1.0", "batch_id": "batch-1", "on_error": "stop",
 "items": [{"certificate_sha256": "<64 hex>", "input_path": "C:/work/doc.pdf",
   "input_sha256": "<64 hex>", "item_id": "item-1", "operation": "pdf-sign",
   "output_path": "C:/work/out.pdf", "profile": "invisible", "parameters": []}]}
```

- Every item binds its input twice: by path **and** by pre-computed SHA-256.
  The preview re-hashes the actual file bytes; a mismatch means the manifest
  is stale or the file changed — either way the batch must not proceed.
- `item_id` values must be unique; input and output identities must not
  collide within the batch or alias each other.
- Manifest size is bounded; oversized input rejects rather than truncating.

## Verified examples (synthetic fixture, this build)

```
> signet batch preview --json < manifest.json       (digest matches the file)
exit 0
{"…","status":"success","data":{"batch_id":"batch-1",
 "execution_authorization":"none","item_count":1,"items":[{"…",
 "input_sha256":"314f86c2…","readiness":…}]},…}

> signet batch preview --json < wrong-digest.json   (input_sha256 does not match)
exit 2
{"…","status":"invalid","error":{"code":"input-digest-mismatch",…}}

> signet batch preview --json < /dev/null            (empty or malformed input)
exit 2 — "status":"invalid","error":{"code":"invalid-input",…}
```

## Reading the result

Each item echoes its bound identities plus a `readiness` assessment. Readiness
is structural only — the certificate is never resolved against a token, the
output is never probed for writability beyond collision shape, and nothing
about the batch is authorized. Warnings always include
`preview-not-a-signature-or-authorization` and
`source-certificate-and-token-not-accessed`; treat them as part of the
contract, not noise.

## Failure and recovery behavior

- `input-digest-mismatch`: the file changed since the manifest was built, or
  the digest was computed over different bytes (encoding, line endings).
  Rebuild the manifest from the exact final files — never edit the hex to
  match a changed file without re-reviewing the content.
- `duplicate-item-id` / `duplicate-input-identity` / `input-output-alias`:
  restructure the batch; collisions are never resolved by precedence.
- `batch-manifest-too-large`: split the batch; the bound exists so a hostile
  or corrupt manifest cannot consume unbounded memory.

## Effect boundaries

Preview reads declared input files only — no other filesystem access, no
writes at all, no network, no token session. Exit codes follow the shared
contract: 0 success, 2 invalid manifest or input. Because execution is
unimplemented, no batch in this build produces signatures; any output claiming
batch-executed signatures is fabricated.
