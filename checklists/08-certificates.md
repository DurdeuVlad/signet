# Token and certificate discovery

**Goal:** Discover tokens and certificates and select the intended key safely without hardcoded identifiers.

**System:** Inspect installed middleware and provider documentation, then implement, test and review iteratively. Shared constraints and states are in [README](README.md).

**Dependencies:** [Verification](01-pdf-verification.md) for certificate/trust diagnostics.

## Checklist

- [ ] **pending** — Add `token list` and `cert list` showing device identity, public certificate fingerprint, subject, issuer, expiration and signing/encryption key usages without exposing private keys or PINs.
- [ ] **pending** — Replace fixed token label and certificate ID with explicit configuration and deterministic selection; fail safely on zero, multiple or ambiguous matches.
- [ ] **pending** — Distinguish renewal, changed key IDs, disconnected token, missing middleware, unsupported mechanism and expired certificate with actionable errors.
- [ ] **pending** — Test multiple certificates, duplicate labels, moved token, changed certificate, absent keys and permission errors; perform a read-only live-device discovery.
- [ ] **pending** — Provide public certificate export and diagnostics without exporting a private key; document which certificate details may be sensitive.

## Skill, eye and execute functions

These are proposed interfaces to implement, not commands available today. Apply the [shared function contract](00-function-contract.md). Each interface must be usable from a person's shell and by an AI using equivalent structured input/output.

- [ ] **pending — Skill:** Provide `pfa-sign help certificates` and an agent-readable local `certificates` skill/reference covering prerequisites, exact examples, schemas, safety, failures and the eye/execute workflow.
- [ ] **pending — Eye:** Provide `pfa-sign cert inspect`: show token and public-certificate fingerprints, key usage, validity and selection ambiguities, with personal identifiers redacted by default. Produce readable text and equivalent versioned JSON; identify unknowns and disclose local/network effects.
- [ ] **pending — Execute:** Provide `pfa-sign cert export --plan PLAN`: export only the selected public certificate to the approved output; list and inspect remain read-only and never export private keys. Bind consequential changes to the reviewed inputs and options; report actual results, not the preview.
- [ ] **pending — Prove all three:** Test the documented skill examples, human and agent interfaces, useful preview and execution, failure output, and absence of forbidden preview effects. Record exact commands, fixtures and results.

## Detailed implementation plan

**File boundaries and ownership:** `operations/certificates.py` owns selection policy and public identity; `adapters/pkcs11_token.py` enumerates devices and public certificates; `adapters/windows_credentials.py` owns the current credential target; `tests/test_certificates.py` mocks adapters and checks live discovery separately. Shared contract types and schema belong to [the architecture plan](00-implementation-plan.md), not vendor adapters.

**Sequence and data flow:** Enumerate tokens and public certificates without login when the middleware permits it; show fingerprint, issuer, expiration, key usages and ambiguities. Explicit selection binds token identity and certificate fingerprint to a plan. At execution re-enumerate and verify the same certificate-key association; never silently select the first duplicate label.

**Human and AI example:** `pfa-sign cert inspect --json`; `pfa-sign cert export-preview --fingerprint FINGERPRINT --plan-out plan.json --output public.cer`; `pfa-sign cert export --plan plan.json`. Export preview describes the future write without creating `public.cer`; only the explicit plan file is written. Command syntax is proposed and public certificate export is separate from signing. CLI text and versioned JSON must carry the same facts; expose equivalent local skill instructions and, after slice 11 exists, an MCP mapping.

**Acceptance-to-test map:** Zero/one/multiple tokens, duplicate labels, certificate rotation, mismatched key ID, unsupported algorithm and token removal → deterministic selection or explicit failure; export a disposable public certificate and verify no private material. Live device discovery must not require showing the PIN. Add automated tests where feasible; preserve redacted commands and result evidence in the change record.

**Risk and rollback:** Keep current token selection and Credential Manager service name backward-compatible until explicit migration is tested; never delete token objects or stored credentials as rollback.

**Unresolved evidence / required capabilities:** SafeNet discovery behavior and matching keys after renewal must be measured on live hardware. A distinct encryption key must not be inferred from a signing certificate.

## Evaluation and evidence

Record redacted fixture and live-device observations, selection logic, tests and errors. Apply adversarial code review.

## Stop conditions and decisions

Never guess which certificate to use when selection is ambiguous. Stop if middleware cannot establish the key association. [DigiSign installation guidance](https://digisign.ro/instalarea-certificatului-digital/).
