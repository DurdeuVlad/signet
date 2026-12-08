# Certificate renewal workflow

**Goal:** The user can understand and complete DigiSign certificate renewal through a documented, authorized flow without exposing the PIN or prematurely committing.

**System:** Research provider requirements, build a safe local guide or supported integration, then test without conducting real renewal. Shared constraints and states are in [README](README.md).

**Dependencies:** [Certificate discovery](08-certificates.md) for replacement detection; [CLI results](10-cli-audit.md) for safe handoff.

## Checklist

- [ ] **pending** — Document current DigiSign renewal prerequisites, expiry windows, document and payment requirements, and whether a supported non-GUI integration exists.
- [ ] **pending** — Implement renewal status and a guided provider handoff where needed; do not invent, reverse-engineer or bypass provider-only workflows.
- [ ] **pending** — Keep contracts, uploads, payments, issuance and submission behind explicit user authorization; never upload identity documents from a test.
- [ ] **pending** — After an authorized renewal, detect the replacement public certificate/key and ask the user to select it; never overwrite or delete existing token contents automatically.
- [ ] **pending** — Test status and certificate rotation with fixtures; live renewal, identity verification and payment remain blocked until specifically authorized.

## Skill, eye and execute functions

These are proposed interfaces to implement, not commands available today. Apply the [shared function contract](00-function-contract.md). Each interface must be usable from a person's shell and by an AI using equivalent structured input/output.

- [ ] **pending — Skill:** Provide `pfa-sign help renewal` and an agent-readable local `renewal` skill/reference covering prerequisites, exact examples, schemas, safety, failures and the eye/execute workflow.
- [ ] **pending — Eye:** Provide `pfa-sign renewal preview`: show certificate expiry, current provider requirements, known eligibility, documents, costs if confirmed, external destinations and required user steps. Produce readable text and equivalent versioned JSON; identify unknowns and disclose local/network effects.
- [ ] **pending — Execute:** Provide `pfa-sign renewal execute --plan PLAN`: perform only an explicitly authorized supported local step or open the provider handoff; report when submission, payment or a user action is still required. Bind consequential changes to the reviewed inputs and options; report actual results, not the preview.
- [ ] **pending — Prove all three:** Test the documented skill examples, human and agent interfaces, useful preview and execution, failure output, and absence of forbidden preview effects. Record exact commands, fixtures and results.

## Detailed implementation plan

**File boundaries and ownership:** `operations/renewal.py` owns eligibility/status and user handoff; `adapters/digisign_renewal.py` contains only documented provider integration; `tests/test_renewal.py` uses synthetic certificate dates and stub provider responses. Shared contract types and schema belong to [the architecture plan](00-implementation-plan.md), not vendor adapters.

**Sequence and data flow:** Inspect selected public certificate and provider-documented rules to show expiry, known requirements, unknown costs and identity/payment/upload steps. Preview is local unless the user requests a disclosed provider read. Execute performs only an authorized supported local action or opens a user-controlled provider handoff; never issue or submit a renewal silently.

**Human and AI example:** `pfa-sign renewal preview --certificate FINGERPRINT --plan-out plan.json --json`; `pfa-sign renewal execute --plan plan.json`. If no supported provider API exists, the execute outcome is `handoff_required`, not a simulated successful renewal. CLI text and versioned JSON must carry the same facts; expose equivalent local skill instructions and, after slice 11 exists, an MCP mapping.

**Acceptance-to-test map:** Certificate before, within and beyond expiry window → correct status with clock assumptions; offline/provider unavailable → unknown; newly issued certificate with changed ID → selection requires explicit confirmation; live purchase, ID upload and legal agreement remain user-controlled. Add automated tests where feasible; preserve redacted commands and result evidence in the change record.

**Risk and rollback:** A preview or guidance update must not touch the token. If a provider renewal has already occurred, explain that issuance cannot be rolled back by deleting local state; never delete old token contents automatically.

**Unresolved evidence / required capabilities:** Confirm current provider API, terms, pricing, required identification and whether certificate rotation may preserve or replace the key.

## Evaluation and evidence

Record provider documentation date, supported/unsupported integration evidence, tests and unresolved decisions. Apply adversarial code review.

## Stop conditions and decisions

Stop before provider commitments, payments, submissions or destructive token changes without explicit authorization. [DigiSign renewal instructions](https://digisign.ro/uploads/Instructiuni-reinnoire-online.pdf).
