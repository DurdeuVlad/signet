# Trusted timestamps and long-term validation

**Goal:** PDF signing can request and verify a timestamp and optionally embed validation material for a documented PAdES profile.

**System:** Research provider requirements, implement and validate against independent evidence. Shared constraints and status definitions are in [README](README.md).

**Dependencies:** [PDF verification](01-pdf-verification.md); [appearance](02-pdf-appearance.md) when combined.

## Checklist

- [ ] **pending** — Determine DigiSign TSA endpoint, entitlement, authentication, rate limits and data sent; obtain separate authorization for account changes or purchases.
- [ ] **pending** — Implement configurable RFC 3161 timestamping with TLS validation, timeouts and explicit failure when a required timestamp is unavailable or invalid.
- [ ] **pending** — Define exact basic, timestamped and long-term profiles and their validation evidence before exposing them; do not infer long-term validity from the PAdES label alone.
- [ ] **pending** — Test real and disposable TSA responses, invalid signatures, nonce mismatch, clock skew, unreachable service and revoked TSA certificates; validate independently.
- [ ] **pending** — Document network disclosures and archival renewal requirements; establish recipient/ONRC interoperability only if authorized and available.

## Skill, eye and execute functions

These are proposed interfaces to implement, not commands available today. Apply the [shared function contract](00-function-contract.md). Each interface must be usable from a person's shell and by an AI using equivalent structured input/output.

- [ ] **pending — Skill:** Provide `pfa-sign help timestamps` and an agent-readable local `timestamps` skill/reference covering prerequisites, exact examples, schemas, safety, failures and the eye/execute workflow.
- [ ] **pending — Eye:** Provide `pfa-sign timestamp preview INPUT --profile PROFILE`: show requested profile, TSA destination, authentication/entitlement status if known, data sent, estimated network operations and unknowns. Produce readable text and equivalent versioned JSON; identify unknowns and disclose local/network effects.
- [ ] **pending — Execute:** Provide `pfa-sign timestamp execute --plan PLAN`: request and validate the timestamp and embed only the explicitly selected profile; report provider, network and validation failures. Bind consequential changes to the reviewed inputs and options; report actual results, not the preview.
- [ ] **pending — Prove all three:** Test the documented skill examples, human and agent interfaces, useful preview and execution, failure output, and absence of forbidden preview effects. Record exact commands, fixtures and results.

## Detailed implementation plan

**File boundaries and ownership:** `operations/timestamps.py` owns requested profile and outcome; `adapters/tsa.py` owns RFC 3161 transport and response parsing; `tests/test_timestamps.py` and local mock-TSA fixtures cover edge cases. Shared contract types and schema belong to [the architecture plan](00-implementation-plan.md), not vendor adapters.

**Sequence and data flow:** Preview states input hash, requested profile, TSA URL/identity, requested network and credential source without sending the document. Execute checks entitlement, requests the correct digest-based timestamp, validates response binding and TSA chain, then includes it and any separately required validation evidence. Preserve separate signature/timestamp trust outcomes.

**Human and AI example:** `pfa-sign timestamp preview sample.pdf --profile pades-b-t --tsa TSA_URL --plan-out plan.json`; `pfa-sign timestamp execute --plan plan.json`. Names and supported profiles are proposed, not current functionality. CLI text and versioned JSON must carry the same facts; expose equivalent local skill instructions and, after slice 11 exists, an MCP mapping.

**Acceptance-to-test map:** Mock valid RFC 3161 response → timestamp verifies; wrong nonce/imprint or untrusted TSA → failure; timeout/offline → no silent untimestamped success; timestamp revocation unknown → indeterminate; B-LT/LTA fixtures require embedded evidence and, for LTA, documented archival renewal. Add automated tests where feasible; preserve redacted commands and result evidence in the change record.

**Risk and rollback:** A failed request must not publish a misleading signed output. Revert to prior package if needed without altering existing signed PDFs or TSA accounts.

**Unresolved evidence / required capabilities:** Provider endpoint, authentication, subscription and qualified timestamp status remain unknown. User authorization is required for payments or account changes.

## Evaluation and evidence

Record profile, TSA configuration, test commands, independent validation and unresolved provider limitations; do not print credentials. Apply adversarial code review.

## Stop conditions and decisions

Stop the timestamped operation if required evidence cannot be validated; do not downgrade silently. Provider credentials and purchases require user action or explicit authorization. [pyHanko timestamping](https://docs.pyhanko.eu/en/stable/cli-guide/signing.html).
