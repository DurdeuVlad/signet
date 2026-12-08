# Settings and diagnostics

**Goal:** Users can configure and troubleshoot local signing and verification without editing source or exposing credentials.

**System:** Compare DigiSigner settings with user needs, implement explicit configuration and safe diagnostics, then test failures. Shared constraints and states are in [README](README.md).

**Dependencies:** [Certificate discovery](08-certificates.md) and [CLI results](10-cli-audit.md).

## Checklist

- [ ] **pending** — Provide validated configuration for token selection, output defaults, network timeout, trust policy, timestamp service and relevant proxy settings; document supported proxy authentication.
- [ ] **pending** — Create `doctor` reporting driver presence, token visibility, public certificate expiry, Windows time, trust-chain and revocation connectivity independently.
- [ ] **pending** — Redact PINs, credentials, personal identifiers and document contents; do not make network requests unless the user requests a check that needs them.
- [ ] **pending** — Test missing driver, invalid configuration, offline, proxy authentication failures, wrong clock, inaccessible trust sources and unsupported platform.
- [ ] **pending** — Document diagnostic boundaries and support links; never repair trust stores or change system security settings automatically.

## Skill, eye and execute functions

These are proposed interfaces to implement, not commands available today. Apply the [shared function contract](00-function-contract.md). Each interface must be usable from a person's shell and by an AI using equivalent structured input/output.

- [ ] **pending — Skill:** Provide `pfa-sign help diagnostics` and an agent-readable local `diagnostics` skill/reference covering prerequisites, exact examples, schemas, safety, failures and the eye/execute workflow.
- [ ] **pending — Eye:** Provide `pfa-sign doctor preview`: show which local checks and optional network destinations would be used and what redacted diagnostic output is expected. Produce readable text and equivalent versioned JSON; identify unknowns and disclose local/network effects.
- [ ] **pending — Execute:** Provide `pfa-sign doctor run --plan PLAN`: run the selected non-destructive checks, clearly report network requests and indeterminate results, and make no automatic trust-store changes. Bind consequential changes to the reviewed inputs and options; report actual results, not the preview.
- [ ] **pending — Prove all three:** Test the documented skill examples, human and agent interfaces, useful preview and execution, failure output, and absence of forbidden preview effects. Record exact commands, fixtures and results.

## Detailed implementation plan

**File boundaries and ownership:** `operations/diagnostics.py` owns check selection and status; `adapters/windows_diagnostics.py` and `adapters/network_diagnostics.py` isolate OS and network reads; `tests/test_diagnostics.py` covers each failure. Shared contract types and schema belong to [the architecture plan](00-implementation-plan.md), not vendor adapters.

**Sequence and data flow:** Preview lists planned local reads and optional network destinations without executing checks. Run uses a reviewed selection, reports driver/token, certificate, clock, chain and endpoint results independently, and redacts identifiers. Network probes and trust status report unknown on timeout; no automatic fix mutates the machine.

**Human and AI example:** `pfa-sign doctor preview --offline --json`; `pfa-sign doctor run --offline --json`; a separate explicitly requested network-enabled plan lists URLs and expected disclosure before probing. CLI text and versioned JSON must carry the same facts; expose equivalent local skill instructions and, after slice 11 exists, an MCP mapping.

**Acceptance-to-test map:** Missing DLL, absent token, expired certificate, clock skew and unreadable trust store → distinct actionable statuses; offline mode → zero network calls; proxy timeout, bad authentication and OCSP failure → indeterminate; logs contain no synthetic secrets or full private certificate identifiers. Add automated tests where feasible; preserve redacted commands and result evidence in the change record.

**Risk and rollback:** Diagnostics are read-only; rollback removes command code only. Configuration edits require an explicit plan and preserve a restorable copy without credentials.

**Unresolved evidence / required capabilities:** Proxy/TSA connectivity checks require known endpoint behavior; decide acceptable timeouts and privacy-sensitive diagnostics based on evidence.

## Evaluation and evidence

Record tests for each diagnostic state, redaction checks and observed live-system capabilities. Apply adversarial code review.

## Stop conditions and decisions

Report indeterminate or actionable failures instead of modifying trust/security settings without authorization. [DigiSign manual](https://digisign.ro/uploads/Manual-de-utilizare-DigiSigner-One-Q2-2015.pdf).
