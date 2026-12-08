# Batch and folder signing

**Goal:** An explicitly selected manifest can be signed reproducibly with per-file outcomes and safe partial-failure recovery.

**System:** Define consent and durable results, implement only supported formats, then test interruption and recovery. Shared constraints and states are in [README](README.md).

**Dependencies:** [Verification](01-pdf-verification.md), [appearance](02-pdf-appearance.md), [CMS](04-cms-p7.md) and [XML](05-xml.md) as applicable; [CLI results](10-cli-audit.md).

## Checklist

- [ ] **pending** — Define a manifest with exact input paths, hashes, destinations, signature profile and per-document user authorization; provide a dry run with no token operation.
- [ ] **pending** — Support PDF and P7M/P7S/XML only as each format is ready; avoid symlink traversal, output collisions, duplicate files and recursive discovery surprises.
- [ ] **pending** — Produce durable per-file success/failure/unknown results. Do not retry an uncertain token operation or claim whole-batch success after partial failure.
- [ ] **pending** — Test changed input after manifest creation, concurrent output creation, interruption, token removal and mixed success; resume only files with known safe state.
- [ ] **pending** — Compare against DigiSign folder and all-pages behavior without asserting DigiSign's separate paid license covers this tool.

## Skill, eye and execute functions

These are proposed interfaces to implement, not commands available today. Apply the [shared function contract](00-function-contract.md). Each interface must be usable from a person's shell and by an AI using equivalent structured input/output.

- [ ] **pending — Skill:** Provide `pfa-sign help batch` and an agent-readable local `batch` skill/reference covering prerequisites, exact examples, schemas, safety, failures and the eye/execute workflow.
- [ ] **pending — Eye:** Provide `pfa-sign batch preview MANIFEST`: enumerate every input hash, proposed output, operation, certificate, collisions, per-file readiness and authorization scope. Produce readable text and equivalent versioned JSON; identify unknowns and disclose local/network effects.
- [ ] **pending — Execute:** Provide `pfa-sign batch execute --plan PLAN`: execute the reviewed manifest with durable per-file receipts and explicit partial or unknown outcomes; do not retry uncertain operations. Bind consequential changes to the reviewed inputs and options; report actual results, not the preview.
- [ ] **pending — Prove all three:** Test the documented skill examples, human and agent interfaces, useful preview and execution, failure output, and absence of forbidden preview effects. Record exact commands, fixtures and results.

## Detailed implementation plan

**File boundaries and ownership:** `operations/batch.py` owns manifest, plan and per-file state; `adapters/batch_journal.py` owns durable receipts; `tests/test_batch.py` covers concurrency and fault injection. Shared contract types and schema belong to [the architecture plan](00-implementation-plan.md), not vendor adapters.

**Sequence and data flow:** Load a manifest of exact paths, content hashes, operation/profile, certificate fingerprint and destinations; preview produces a per-item plan and aggregated risk/authorization scope. Execute verifies each item just before delegated single-file operation, journals planned/started/succeeded/failed/unknown, and stops or continues according to the reviewed policy.

**Human and AI example:** `pfa-sign batch preview manifest.json --plan-out plan.json --json`; `pfa-sign batch execute --plan plan.json --json`. A manifest is data, not evidence that the signer authorized every item. CLI text and versioned JSON must carry the same facts; expose equivalent local skill instructions and, after slice 11 exists, an MCP mapping.

**Acceptance-to-test map:** Three-file run with one invalid → per-file results and nonzero partial status; source replacement, duplicate destinations and symlink escape → no unsafe write; interruption after token call → unknown, not retried; restart reconciles journal and output before offering resume. Add automated tests where feasible; preserve redacted commands and result evidence in the change record.

**Risk and rollback:** No global rollback can undo a cryptographic signature; preserve receipts and only remove operation-created temporary files. Offer explicit user-directed recovery for completed outputs.

**Unresolved evidence / required capabilities:** Require an authorized set of disposable real-token documents and independent per-item validation; do not treat DigiSign license pricing as permission for unattended signatures.

## Evaluation and evidence

Capture manifests, authorized disposable fixtures, per-file receipts and interruption/recovery outcomes. Apply adversarial code review.

## Stop conditions and decisions

Stop or skip individual files with missing authorization, changed bytes or uncertain prior outcomes; record the reason. [DigiSign multiple-signature options](https://digisign.ro/produse-servicii/semnare-multipla/).
