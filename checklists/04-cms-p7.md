# P7M and P7S signing, verification and extraction

**Goal:** The CLI signs, inspects, verifies and safely extracts interoperable attached and detached CMS/PKCS#7 files.

**System:** Compare DigiSigner fixtures and maintained implementations, then implement, test and review iteratively. Shared constraints and states are in [README](README.md).

**Dependencies:** [PDF verification](01-pdf-verification.md) for shared trust policy; [timestamps](03-timestamps.md) for timestamped output.

## Checklist

- [ ] **pending** — Define `cms sign`, `cms verify` and `cms extract` for attached P7M, attached P7S and detached P7S. Identify content using ASN.1 semantics, not extensions alone.
- [ ] **pending** — Implement PKCS#7/CAdES SHA-256 token signing, certificate embedding and explicit detached content; document encoding and profile limits.
- [ ] **pending** — Implement co-signature and countersignature as distinct operations preserving prior signatures; reject unsupported structures instead of silently rewriting them.
- [ ] **pending** — Test chain, revocation and each signature independently; reject wrong detached input, modified content, malformed CMS, unknown signer, expiry and revocation accurately.
- [ ] **pending** — Cross-verify disposable DigiSigner and OpenSSL fixtures in both directions, including extraction and multi-signer cases. Never overwrite existing files.

## Skill, eye and execute functions

These are proposed interfaces to implement, not commands available today. Apply the [shared function contract](00-function-contract.md). Each interface must be usable from a person's shell and by an AI using equivalent structured input/output.

- [ ] **pending — Skill:** Provide `pfa-sign help cms` and an agent-readable local `cms` skill/reference covering prerequisites, exact examples, schemas, safety, failures and the eye/execute workflow.
- [ ] **pending — Eye:** Provide `pfa-sign cms preview INPUT --mode MODE`: inspect attached/detached structure and signers, show operation, selected format, detached content hash, output and trust requirements. Produce readable text and equivalent versioned JSON; identify unknowns and disclose local/network effects.
- [ ] **pending — Execute:** Provide `pfa-sign cms execute --plan PLAN`: sign, co-sign, countersign, verify or extract only the selected operation, preserving previous signers and returning individual outcomes. Bind consequential changes to the reviewed inputs and options; report actual results, not the preview.
- [ ] **pending — Prove all three:** Test the documented skill examples, human and agent interfaces, useful preview and execution, failure output, and absence of forbidden preview effects. Record exact commands, fixtures and results.

## Detailed implementation plan

**File boundaries and ownership:** `operations/cms.py` owns operation semantics; `adapters/cms_codec.py` wraps maintained CMS/ASN.1 and PKCS#11 functionality; `tests/test_cms.py` and independently generated DER/PEM fixtures cover interoperability. Shared contract types and schema belong to [the architecture plan](00-implementation-plan.md), not vendor adapters.

**Sequence and data flow:** Parse CMS content type before selecting attached/detached behavior. Preview records mode, content hash, existing signers, algorithm, output and certificate. Execute signs, verifies or extracts only that operation; co-sign preserves content while countersign binds the selected signature rather than the original content.

**Human and AI example:** `pfa-sign cms preview sample.txt --operation sign --mode p7s-detached --output sample.p7s --plan-out plan.json`; `pfa-sign cms execute --plan plan.json`; `cms verify` pairs detached data explicitly. CLI text and versioned JSON must carry the same facts; expose equivalent local skill instructions and, after slice 11 exists, an MCP mapping.

**Acceptance-to-test map:** Attached and detached fixtures verified in DigiSigner and OpenSSL → correct content and signer; wrong detached file → invalid; co-sign/countersign → preserve original signatures; unknown CMS content and output collisions → fail safely. Exercise revoked, expired and offline outcomes separately. Add automated tests where feasible; preserve redacted commands and result evidence in the change record.

**Risk and rollback:** Output files are new, never overwrite input; rollback disables CMS commands without deleting created artifacts.

**Unresolved evidence / required capabilities:** Record DigiSigner actual P7M/P7S encodings, CAdES level and co/countersign semantics from fixtures before claiming interoperability.

## Evaluation and evidence

Record formats, fixture provenance, commands and independent validator results, redacted as needed. Apply adversarial code review; no live official documents without authorization.

## Stop conditions and decisions

Stop if the actual DigiSigner format or required signature profile cannot be determined; report the missing evidence. [OpenSSL CMS](https://docs.openssl.org/master/man1/openssl-cms/); [DigiSign manual](https://digisign.ro/uploads/Manual-de-utilizare-DigiSigner-One-Q2-2015.pdf).
