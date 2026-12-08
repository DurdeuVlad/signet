# Agent-facing CLI, results and audit

**Goal:** CLI operations provide stable automation interfaces with accurate receipts and no secret leakage.

**System:** Define observable contracts, implement and test failure semantics, then review adversarially. Shared constraints and states are in [README](README.md).

**Dependencies:** [Verification](01-pdf-verification.md) and [certificate discovery](08-certificates.md) for common result and identity fields; define interfaces without blocking independent work.

## Checklist

- [ ] **pending** — Define versioned JSON result schemas, stdout/stderr separation and exit codes for success, invalid input/signature, indeterminate trust, authentication and operational failure.
- [ ] **pending** — Provide inspect/prepare outputs with input SHA-256, requested operation and destination; treat the hash as integrity, never as proof of user consent.
- [ ] **pending** — Implement opt-in local audit records with time, operation, input/output hashes, certificate fingerprint and outcome; exclude PINs, contents and unnecessary personal data.
- [ ] **pending** — Handle stale PIN, lockout, concurrency, cancellation and uncertain outcomes without repeated automatic attempts. Prevent overwrites and credential leakage through errors or logs.
- [ ] **pending** — Test schemas, Unicode paths, offline behavior, log permissions/failure, crashes and credential deletion failure. Document the same-Windows-account PIN access risk.

## Skill, eye and execute functions

These are proposed interfaces to implement, not commands available today. Apply the [shared function contract](00-function-contract.md). Each interface must be usable from a person's shell and by an AI using equivalent structured input/output.

- [ ] **pending — Skill:** Provide `pfa-sign help cli-audit` and an agent-readable local `cli-audit` skill/reference covering prerequisites, exact examples, schemas, safety, failures and the eye/execute workflow.
- [ ] **pending — Eye:** Provide `pfa-sign audit preview --operation OP`: show a sample result schema and proposed redacted audit event, storage destination, retention and any missing input without writing a log. Produce readable text and equivalent versioned JSON; identify unknowns and disclose local/network effects.
- [ ] **pending — Execute:** Provide `pfa-sign audit execute --plan PLAN`: perform the explicitly requested local audit configuration or record an actual operation outcome without storing PINs or document contents. Bind consequential changes to the reviewed inputs and options; report actual results, not the preview.
- [ ] **pending — Prove all three:** Test the documented skill examples, human and agent interfaces, useful preview and execution, failure output, and absence of forbidden preview effects. Record exact commands, fixtures and results.

## Detailed implementation plan

**File boundaries and ownership:** `contracts.py` owns request/result/exit code types; `cli.py` owns text and JSON serialization; `operations/audit.py` owns event semantics; `adapters/audit_store.py` owns local storage; `tests/test_cli_contract.py` and `tests/test_audit.py` enforce interfaces. Shared contract types and schema belong to [the architecture plan](00-implementation-plan.md), not vendor adapters.

**Sequence and data flow:** Parse and validate input once, translate application outcomes into a versioned result envelope, write readable text or JSON with no mixed diagnostics, and emit a redacted audit event only when configured. Include operation, time, hashes, certificate fingerprint and outcome; plan hash is not an approval token.

**Human and AI example:** `pfa-sign audit preview --operation pdf-sign --plan-out plan.json --json`; `pfa-sign audit execute --plan plan.json`; `pfa-sign verify run sample.pdf --json`. Use the shared exit-code mapping, and keep `auth`, `status`, `logout`, and legacy `sign` compatible during migration. CLI text and versioned JSON must carry the same facts; expose equivalent local skill instructions and, after slice 11 exists, an MCP mapping.

**Acceptance-to-test map:** Schema snapshot and equivalent text/JSON semantic assertions; wrong input, invalid signature, indeterminate trust, missing token and I/O failure → distinct statuses; simulated audit write failure → explicit policy outcome; scan outputs/logs for synthetic PINs and document content; concurrent writes and restart → parseable durable events. Add automated tests where feasible; preserve redacted commands and result evidence in the change record.

**Risk and rollback:** New structured output must not break existing text commands without a documented compatibility window. Roll back package to prior version while leaving user audit records and Windows credentials untouched.

**Unresolved evidence / required capabilities:** Choose retention, access controls and whether audit failure blocks signing as documented policy; ask the user only if the choice materially changes expected operation or data exposure.

## Evaluation and evidence

Record schema examples, tests, redaction checks, durable outputs and recovery behavior. Apply adversarial code review.

## Stop conditions and decisions

Stop when authorization is absent or operation outcome is unknown; never generate a success receipt on a failed write. [Python argparse](https://docs.python.org/3/library/argparse.html).
