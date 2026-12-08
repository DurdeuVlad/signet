# PDF verification and revocation

**Goal:** A verify command reports integrity, signer trust, revocation, timestamps and coverage independently for every PDF signature.

**System:** Inspect the existing CLI and authoritative validator behavior; implement, test real outcomes, review failures and update evidence iteratively. Shared constraints and status definitions are in [README](README.md).

**Dependencies:** None; start from the existing disposable live-token PDF.

## Checklist

- [ ] **pending** — Implement `pfa-sign verify run INPUT.pdf --json`, with documented exit codes and per-signature results: valid, invalid, indeterminate and operational error.
- [ ] **pending** — Separately report signed byte coverage, later changes, signer identity, certificate chain and trust anchor, time validity, OCSP/CRL and timestamp status. Never equate unknown or disabled revocation with full validity.
- [ ] **pending** — Reproduce the DigiSign OCSP/CRL error observed on the live-token PDF; investigate responder authorization and chain sources without disabling checks or trusting an intermediate merely to get a pass.
- [ ] **pending** — Test intact, altered, unsigned, malformed, expired, revoked and offline fixtures, and multiple signatures; ensure failure and indeterminate states cannot report full success.
- [ ] **pending** — Validate a disposable live-token PDF independently in a signature-aware PDF reader; record reader version, trust configuration, detailed result and limits. Check recipient compatibility only when authorized.

## Skill, eye and execute functions

These are proposed interfaces to implement, not commands available today. Apply the [shared function contract](00-function-contract.md). Each interface must be usable from a person's shell and by an AI using equivalent structured input/output.

- [ ] **pending — Skill:** Provide `pfa-sign help pdf-verification` and an agent-readable local `pdf-verification` skill/reference covering prerequisites, exact examples, schemas, safety, failures and the eye/execute workflow.
- [ ] **pending — Eye:** Provide `pfa-sign verify inspect INPUT`: list signature fields, byte coverage, signer and visible appearance; show verification policy and offline/network plan, without asserting trust. Produce readable text and equivalent versioned JSON; identify unknowns and disclose local/network effects.
- [ ] **pending — Execute:** Provide `pfa-sign verify run INPUT`: perform read-only cryptographic and policy validation; separately report integrity, chain, revocation and timestamp; do not mutate the input. Bind consequential changes to the reviewed inputs and options; report actual results, not the preview.
- [ ] **pending — Prove all three:** Test the documented skill examples, human and agent interfaces, useful preview and execution, failure output, and absence of forbidden preview effects. Record exact commands, fixtures and results.

## Detailed implementation plan

**File boundaries and ownership:** `operations/pdf_verify.py` owns verification policy; `adapters/pdf_validation.py` wraps pyHanko and trust/revocation providers; `tests/test_pdf_verify.py` and disposable PDF/OCSP fixtures prove behavior. Shared contract types and schema belong to [the architecture plan](00-implementation-plan.md), not vendor adapters.

**Sequence and data flow:** Inspect PDF signature fields and revisions without token login. For `verify run`, validate each signature at a stated time, then map cryptographic integrity, modification coverage, chain, revocation and timestamp into separate statuses. Return `unsigned` distinctly and derive overall status conservatively; offline or unavailable revocation is indeterminate under a policy requiring it.

**Human and AI example:** `pfa-sign verify inspect fixture.pdf --json` → signature inventory; `pfa-sign verify run fixture.pdf --json` → per-signature outcome. Both commands are proposed and may perform disclosed network reads only when enabled. CLI text and versioned JSON must carry the same facts; expose equivalent local skill instructions and, after slice 11 exists, an MCP mapping.

**Acceptance-to-test map:** Intact known-trusted fixture → valid with chain and good revocation evidence; flip a signed byte → invalid; offline/missing OCSP → indeterminate, exit 4; unsigned → unsigned, not valid; expired/revoked/partial coverage and unknown signature filter → explicit per-signature status. Reproduce the actual DigiSign failure and independently record a PDF reader’s trust policy and result. Add automated tests where feasible; preserve redacted commands and result evidence in the change record.

**Risk and rollback:** Ship verification as an additive command; rollback removes the new command and leaves PDFs untouched. If pyHanko and a reader disagree, preserve both reports and identify trust/time/profile differences rather than selecting the favorable result.

**Unresolved evidence / required capabilities:** Require representative provider OCSP/CRL and reader evidence before full-trust claims; format/profile conformance must be independently assessed.

## Evaluation and evidence

Record changed files, commands, fixture provenance and redacted validator output. Mock success is not a live reader result. Require adversarial review before declaring code merge-ready.

## Stop conditions and decisions

Stop the affected verification if trust evidence or a valid policy is unavailable; return indeterminate with a reason. Escalate only consequential trust-policy decisions. [pyHanko signing and validation context](https://docs.pyhanko.eu/en/stable/cli-guide/signing.html).
