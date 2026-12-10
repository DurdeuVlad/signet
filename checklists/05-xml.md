# XML signatures and verification

**Goal:** The CLI signs and validates the XML signature forms required by actual recipient workflows.

**System:** Determine the interoperability target, evaluate established libraries, then implement, test and review. Shared constraints and states are in [README](README.md).

**Dependencies:** [PDF verification](01-pdf-verification.md) for shared trust reporting; [CMS](04-cms-p7.md) for a shared signing interface where useful.

## Checklist

- [ ] **blocked** — Identify DigiSign XML output and actual recipient requirements for XMLDSig/XAdES, transforms and placement; the 2026-12-09 determination is `supported_profile=none` because recipient rules and a disposable vendor fixture are missing. See [the XML specification](../rust-specs/05-xml.md#profile-determination--2026-12-09) and [XML profile evidence](../docs/xml-profile-evidence.md).
- [ ] **pending** — Evaluate SignXML or a maintained alternative with SafeNet PKCS#11. Prove hardware-key signing without exporting the private key.
- [ ] **blocked** — Implement sign and verify with exact reference resolution, canonicalization and namespace handling; disable external entities and unsafe external references/transforms. Blocked until a supported profile exists.
- [ ] **blocked** — Test signature wrapping, duplicate IDs, modified signed nodes, altered unsigned nodes, invalid trust and malformed XML; expose exactly which element was signed. Blocked until implementation is authorized by a supported profile.
- [ ] **blocked** — Cross-verify DigiSigner and independent-validator fixtures in both directions. Do not infer XAdES or recipient compliance from a valid XML signature alone. Blocked until both fixtures exist.

## Skill, eye and execute functions

These are proposed interfaces to implement, not commands available today. Apply the [shared function contract](00-function-contract.md). Each interface must be usable from a person's shell and by an AI using equivalent structured input/output.

- [ ] **pending — Skill:** Provide `pfa-sign help xml-signatures` and an agent-readable local `xml-signatures` skill/reference covering prerequisites, exact examples, schemas, safety, failures and the eye/execute workflow.
- [ ] **pending — Eye:** Provide `pfa-sign xml preview INPUT --operation OP`: show parsed root, target element and IDs, signature references, canonicalization, transforms, certificate and output; flag unsafe or ambiguous XML. Produce readable text and equivalent versioned JSON; identify unknowns and disclose local/network effects.
- [ ] **pending — Execute:** Provide `pfa-sign xml execute --plan PLAN`: sign or verify the exact selected XML node and references, reporting signed content and validation outcomes without external-entity expansion. Bind consequential changes to the reviewed inputs and options; report actual results, not the preview.
- [ ] **pending — Prove all three:** Test the documented skill examples, human and agent interfaces, useful preview and execution, failure output, and absence of forbidden preview effects. Record exact commands, fixtures and results.

## Detailed implementation plan

**File boundaries and ownership:** `operations/xml_sign.py` owns reference and policy choices; `adapters/xml_security.py` wraps parser, XMLDSig/XAdES and token signer; `tests/test_xml_security.py` holds safe synthetic XML and attack cases. Shared contract types and schema belong to [the architecture plan](00-implementation-plan.md), not vendor adapters.

**Sequence and data flow:** Inspect root, unique IDs, references and transforms using a hardened parser; preview identifies exact node and signed reference set. Execute rechecks bytes and selected signing key, canonicalizes according to a verified profile, signs or verifies, and returns signed node identity plus independent trust status.

**Human and AI example:** `pfa-sign xml preview sample.xml --operation sign --target-id Invoice1 --output signed.xml --plan-out plan.json`; `pfa-sign xml execute --plan plan.json`. Exact profile/flags remain proposed pending recipient evidence. CLI text and versioned JSON must carry the same facts; expose equivalent local skill instructions and, after slice 11 exists, an MCP mapping.

**Acceptance-to-test map:** Known-good reference → verification identifies the intended node; duplicate IDs, entity expansion, external reference, wrapping and changed signed data → fail; harmless unsigned-node changes → explicitly indicated rather than silently attributed to signer; compare DigiSigner fixtures both ways. Add automated tests where feasible; preserve redacted commands and result evidence in the change record.

**Risk and rollback:** Keep XML support isolated; do not alter source documents or disable safe parser restrictions to improve compatibility.

**Unresolved evidence / required capabilities:** SignXML hardware-token compatibility remains unproven. Commission Implementing Regulation (EU) 2026/248 supplies a public-sector XAdES baseline recognition floor, but DigiSigner XML output bytes, a disposable vendor fixture and concrete recipient XML workflow/reference rules remain missing; the 2026-12-09 supported-profile result is `none`, so stop profile-specific claims until the evidence in [XML profile evidence](../docs/xml-profile-evidence.md) exists.

## Evaluation and evidence

Record format, profile, library choices, adversarial fixtures and independent verification results. A software-key test does not prove token support. Apply adversarial code review.

## Stop conditions and decisions

Stop if token integration or recipient requirements are unknown; report the missing evidence rather than inventing a profile. [SignXML](https://github.com/XML-Security/signxml); [DigiSign instructions](https://digisign.ro/suport/instructiuni/).
