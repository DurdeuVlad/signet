# PDF preview and review

**Goal:** Users and agents can identify and review exactly the PDF bytes that will be signed.

**System:** Define the review boundary, build a local preview workflow, then test that displayed and signed bytes agree. Shared constraints and states are in [README](README.md).

**Dependencies:** [PDF appearance](02-pdf-appearance.md) for placement; [CLI results](10-cli-audit.md) for hashes.

## Checklist

- [ ] **pending** — Provide a local preview/open workflow for the immutable input snapshot and display the exact SHA-256 and destination before approval.
- [ ] **pending** — If visible placement is supported, render page dimensions, rotation and a non-signing placement preview with page-number conventions clearly stated.
- [ ] **pending** — Test changed files between preview and signing, large documents, malformed PDFs, font rendering and paths with spaces; abort on hash mismatch.
- [ ] **pending** — Avoid uploading documents for preview or using a web viewer without explicit permission; document risks from local PDF viewers.
- [ ] **pending** — Confirm the preview represents the exact byte sequence used by the signer; test annotations and post-preview edits cannot silently change signed content.

## Skill, eye and execute functions

These are proposed interfaces to implement, not commands available today. Apply the [shared function contract](00-function-contract.md). Each interface must be usable from a person's shell and by an AI using equivalent structured input/output.

- [ ] **pending — Skill:** Provide `pfa-sign help preview` and an agent-readable local `preview` skill/reference covering prerequisites, exact examples, schemas, safety, failures and the eye/execute workflow.
- [ ] **pending — Eye:** Provide `pfa-sign document preview INPUT`: render the exact input locally with page geometry, hash and proposed overlay; show whether the rendering is an estimate and disclose artifact location. Produce readable text and equivalent versioned JSON; identify unknowns and disclose local/network effects.
- [ ] **pending — Execute:** Provide `pfa-sign document execute --plan PLAN`: perform the selected downstream action against the same reviewed bytes; preview or verification alone remains read-only. Bind consequential changes to the reviewed inputs and options; report actual results, not the preview.
- [ ] **pending — Prove all three:** Test the documented skill examples, human and agent interfaces, useful preview and execution, failure output, and absence of forbidden preview effects. Record exact commands, fixtures and results.

## Detailed implementation plan

**File boundaries and ownership:** `operations/preview.py` owns snapshot identity and preview metadata; `adapters/pdf_render.py` owns local rendering; `tests/test_preview.py` tests geometry, hashes and artifact lifecycle. Shared contract types and schema belong to [the architecture plan](00-implementation-plan.md), not vendor adapters.

**Sequence and data flow:** Read or create an immutable snapshot, compute its digest, render a requested page with crop box/rotation metadata and optional non-final signature overlay, then show exact source, preview artifact and destination. The signer later consumes the same bytes or verifies their digest. Eye is non-mutating except explicitly requested local preview/plan artifacts.

**Human and AI example:** `pfa-sign document preview sample.pdf --page 1 --preview-out preview.png --plan-out plan.json --json`; inspect PNG and text/JSON geometry; `pfa-sign pdf-sign execute --plan plan.json` executes only when separately authorized. CLI text and versioned JSON must carry the same facts; expose equivalent local skill instructions and, after slice 11 exists, an MCP mapping.

**Acceptance-to-test map:** One-page and rotated PDF → visual overlay matches stated coordinates; Unicode fonts and high-DPI scaling → legible; input changed after preview → reject; preview without output paths → no persistent files; corrupt/large PDFs → bounded failure and cleanup. Test nonvisual equivalent for screen readers. Add automated tests where feasible; preserve redacted commands and result evidence in the change record.

**Risk and rollback:** Remove only temporary artifacts created by the preview; never remove a user-requested preview or source file during package rollback.

**Preview-execution binding status (issue 12.03 evidence):** PVR04 rejection gates are implemented and proven by mutation evidence: source-byte replacement rejects as input changed before any token access; forged page dimensions, out-of-bounds rectangles and nonexistent pages reject as geometry mismatch even when the mutated plan is honestly re-authorized; missing, unresolvable or substituted certificates reject as certificate unresolved with unmutated authorization; expired plans and missing/mismatched authorization reject distinctly. PVR02 final disposable-signature placement comparison remains **environment-unsupported**: live signing is not implemented in this environment, so no final signature exists to measure against the preview overlay. The tolerance claim is unverified, not failed — it must be evidenced on a host with signing capability before any parity claim is made.

**Unresolved evidence / required capabilities:** PDF renderer selection, trust/sandbox properties, visual accuracy and maximum document resource policy require documented evidence and test observations.

## Evaluation and evidence

Record rendered preview and signed input hashes, test commands, failure outcomes and local viewer limitations. Apply adversarial code review.

## Stop conditions and decisions

Stop if previewed and signed bytes cannot be bound or user authorization is absent. [pyHanko PDF signing](https://docs.pyhanko.eu/en/stable/cli-guide/signing.html).
