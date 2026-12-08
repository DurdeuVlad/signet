# 07 — Batch and folder operations

Status: **specified; no batch implementation or live batch evidence**. Checklist [07](../checklists/07-batch.md); shared [contract](00-system-contract.md), [PDF](02-pdf-appearance.md), [CMS](04-cms-p7.md), [XML](05-xml.md), [audit](10-cli-audit.md).

## Objective

Process an explicit finite manifest of reviewed files through already-supported single-file operations, with per-file outcomes and crash-safe recovery. A folder convenience command may generate a manifest for review; it must not implicitly sign a newly appearing file. Batch execution does not expand authorization beyond the user's specific grant. A manifest hash detects changes but does not establish consent.

## Skill, eye and execute

| Type | Proposed interface | Behavior |
| --- | --- | --- |
| Skill | `pfa-sign help batch`; `skills/batch/SKILL.md` | Describe manifest schema, per-file authorization, failure policy, receipts and recovery. |
| Eye | `pfa-sign batch preview MANIFEST [--plan-out PLAN] [--json]` | Enumerate explicitly listed inputs/hashes, operations, certificates, output paths, collisions and per-item readiness; no signing, credential access or network. Write no persistent artifact unless the plan path is explicitly requested. |
| Execute | `pfa-sign batch execute --plan PLAN [--json]` | Recheck plan and each item; run only authorized operations with documented sequential/continuation policy and durable per-item receipt. |
| MCP | `batch_preview`, `batch_execute` | Same service; a host confirmation or reviewed manifest alone is not evidence that each item was authorized. |

Manifest schema version `1.0` includes `batch_id`, ordered `items[]`, `on_error=stop|continue`, and for each item a unique `item_id`, operation/profile, input path/SHA-256, output path, selected certificate fingerprint and optional format-specific parameters. The preview rejects empty manifests, duplicate IDs, duplicate input file identities, duplicate output file identities, input/output aliasing and unsupported operations. Batch plans bind the complete ordered manifest, not just a folder path. Review includes exact item count, normalized resolved file identities and risks; do not expose PIN or document contents.

## Rust ownership and behavior

`signet-core::batch` owns manifest validation, state machine and aggregation. `signet-platform::journal` provides durable append/write and recovery using an isolated local application-data store; `signet-core` delegates each item to the existing single-file operation. Do not duplicate signing, hashing, trust or publication policy. Token operations are sequential by default to avoid shared PKCS#11 session concurrency and accidental lockout. Batch concurrency is not enabled until adapter behavior is independently proved.

1. Preview resolves paths under the caller-authorized scope, handles symlinks/reparse points explicitly, computes hashes and checks destinations without creating them. A folder generator returns a proposed manifest and reports hidden files, recursion and exclusions; it never signs.
2. At execute, check plan expiry, complete manifest digest, existing authorization, certificate/token and per-item output identities. Re-open each input and compute its exact hash immediately before the single-file operation; if changed, mark that item `blocked` before token access.
3. Durable item states are `not_started`, `started`, `succeeded`, `failed`, `blocked`, `unknown`. Write the intent/state transition before a potentially non-idempotent token call and record resulting output hash only after durable no-overwrite publication. Journal data contains no PIN, document content or private key.
4. On error, follow the reviewed `stop|continue` setting. A token removal, uncertain token result, process crash after `started`, unavailable journal or output with unconfirmed provenance yields `unknown`; never silently retry. Reconciliation inspects planned output and stored receipt and requires explicit user direction when state remains ambiguous.
5. Return total counts and a record per `item_id`; `partial` is nonzero and cannot be called successful. Network operations such as TSA/revocation require explicit profile and network policy per item, with destination disclosure; preview does not contact them.

## Acceptance matrix

| ID | Case | Required result |
| --- | --- | --- |
| B01 | Three valid synthetic items | Three outputs with corresponding input/output hashes and durable success records. |
| B02 | One invalid item with `stop` and `continue` | Different documented continuation; aggregate partial/nonzero and accurate per-item outcomes. |
| B03 | Duplicate output, path alias, reparse-point escape or new folder entry after preview | Block before unsafe action; unlisted new entry is never signed. |
| B04 | Input replaced after preview, token/certificate changed | Affected item blocked before signing; no output replacement. |
| B05 | Crash before durable intent, between intent and token call, after token call, and after publish before receipt | `not_started` only if durable intent was never written; once intent is durable and a call may have begun, report `unknown` until reconciled, including the intent-to-call gap. Never retry automatically or label uncertain work success. |
| B06 | Journal unavailable/disk full/token removed/wrong PIN | Stop safely; no repeated PIN attempts or success receipt without durable output. |
| B07 | Authorized disposable live-token batch with independent verification | Every completed output independently verifies to the extent supported; unverified revocation remains explicit. |

## Gates and rollback

The signed-file set, supported formats and journal retention depend on completed individual slices and user policy. The ability to place multiple appearances on PDF pages is separate from signing multiple PDFs and depends on [02](02-pdf-appearance.md). A signature cannot be undone by rolling back software; keep receipts and user outputs. Never delete or overwrite user files as batch cleanup. DigiSign's licensing of its application does not itself license or prohibit this tool; do not make unsupported claims. Sources: [DigiSign multiple-signature options](https://digisign.ro/produse-servicii/semnare-multipla/), [cryptoki session behavior](https://docs.rs/cryptoki/latest/cryptoki/error/enum.RvError.html).
