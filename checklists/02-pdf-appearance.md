# PDF signature appearance and multiple signers

**Goal:** Users can produce invisible or visible cryptographic PDF signatures with controlled placement and existing signatures preserved.

**System:** Inspect existing behavior, implement against real PDF constraints, test and review iteratively. Shared constraints and status definitions are in [README](README.md).

**Dependencies:** [PDF verification](01-pdf-verification.md) for proof of produced signatures.

## Checklist

- [ ] **pending** — Add invisible/visible selection, page and rectangle, size, signer label, location and reason; validate bounds and reject ambiguous placement.
- [ ] **pending** — Connect the appearance to a cryptographic signature field rather than a cosmetic stamp. Support Romanian characters and clarify display labels do not change certificate identity.
- [ ] **pending** — Support existing empty fields and unique new fields; honor DocMDP/certification restrictions and never silently invalidate earlier signatures.
- [ ] **pending** — Test rotated/mixed-size pages, invalid coordinates, encrypted/malformed PDFs and repeated signing; independently inspect the appearance and verify all signatures.
- [ ] **pending** — Determine whether DigiSign's all-pages option creates one signature with repeated appearances or multiple signatures; test and document before claiming exact parity.

## Skill, eye and execute functions

These are proposed interfaces to implement, not commands available today. Apply the [shared function contract](00-function-contract.md). Each interface must be usable from a person's shell and by an AI using equivalent structured input/output.

- [ ] **pending — Skill:** Provide `pfa-sign help pdf-appearance` and an agent-readable local `pdf-appearance` skill/reference covering prerequisites, exact examples, schemas, safety, failures and the eye/execute workflow.
- [ ] **pending — Eye:** Provide `pfa-sign pdf-sign preview INPUT --page N --rect X,Y,W,H`: render an unsigned local preview of the chosen appearance on the exact input and show page geometry, certificate, hash, output and existing signatures. Produce readable text and equivalent versioned JSON; identify unknowns and disclose local/network effects.
- [ ] **pending — Execute:** Provide `pfa-sign pdf-sign execute --plan PLAN`: sign the reviewed bytes with the selected certificate and appearance; preserve earlier signatures or fail on a restricting policy. Bind consequential changes to the reviewed inputs and options; report actual results, not the preview.
- [ ] **pending — Prove all three:** Test the documented skill examples, human and agent interfaces, useful preview and execution, failure output, and absence of forbidden preview effects. Record exact commands, fixtures and results.

## Detailed implementation plan

**File boundaries and ownership:** `operations/pdf_sign.py` owns PDF signing/placement policy; `adapters/pdf_signing.py` implements pyHanko and token calls; `adapters/render_pdf.py` renders previews; `tests/test_pdf_appearance.py` exercises geometry and signatures. Shared contract types and schema belong to [the architecture plan](00-implementation-plan.md), not vendor adapters.

**Sequence and data flow:** Build a plan from an immutable input snapshot, selected certificate fingerprint, page number, coordinate system, rectangle, appearance text and output path. Eye renders a labeled local approximation. Execute checks hash/geometry/token and DocMDP again, then signs an incremental update with a unique field name; never claim the preview itself is a signature.

**Human and AI example:** `pfa-sign pdf-sign preview sample.pdf --page 1 --rect 40,40,220,90 --output signed.pdf --plan-out plan.json --preview-out preview.png`; `pfa-sign pdf-sign execute --plan plan.json`. Coordinates and flags are proposed and must be documented before implementation. CLI text and versioned JSON must carry the same facts; expose equivalent local skill instructions and, after slice 11 exists, an MCP mapping.

**Acceptance-to-test map:** First/last page, portrait/landscape, crop boxes and 90/180/270-degree rotation → preview and signature occupy the same intended area; out-of-bounds → no signature; sign an already signed fixture → earlier signature stays valid and permitted changes are reported; existing output and changed source → no write. Add automated tests where feasible; preserve redacted commands and result evidence in the change record.

**Risk and rollback:** Keep existing invisible sign behavior available until the new command and installed wrapper are tested. Do not remove prior signed versions; rollback the package/launcher, not user PDFs.

**Unresolved evidence / required capabilities:** Use a disposable real-token PDF, a local reader rendering and independent signature validation; decide one signature versus repeated visual appearances after observing DigiSigner.

## Evaluation and evidence

Record commands, screenshots and redacted signature-validation results for disposable fixtures. A visible image alone is not proof of signing. Apply adversarial code review.

## Stop conditions and decisions

Stop if modifying the PDF violates an existing signature policy or the requested placement cannot be represented safely. [DigiSign manual](https://digisign.ro/uploads/Manual-de-utilizare-DigiSigner-One-Q2-2015.pdf); [pyHanko PDF signing](https://docs.pyhanko.eu/en/stable/cli-guide/signing.html).
