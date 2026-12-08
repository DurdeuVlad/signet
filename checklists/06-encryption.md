# Certificate-based encryption and decryption

**Goal:** Encrypt for one or more recipients and decrypt with an appropriate token-held key in a documented interoperable format.

**System:** Inspect DigiSign formats, evaluate safe implementations, then implement and test with disposable data. Shared constraints and states are in [README](README.md).

**Dependencies:** [Certificate discovery](08-certificates.md); [verification](01-pdf-verification.md) for certificate checks.

## Checklist

- [ ] **pending** — Determine DigiSigner encryption format, algorithms and key-usage requirements with disposable fixtures; confirm a suitable encryption certificate/key is available before live token decryption.
- [ ] **pending** — Implement explicit recipient certificate selection and key-usage checks. Choose modern authenticated encryption where the interoperable format permits it; reject unsupported or expired recipients.
- [ ] **pending** — Implement token-backed decryption without exporting private keys; prevent overwriting plaintext. Do not assume the signing certificate is an encryption certificate.
- [ ] **pending** — Test multiple recipients, wrong/missing private key, tampered ciphertext, malformed input, collisions and cleanup after failure.
- [ ] **pending** — Cross-decrypt fixtures with DigiSigner and an independent implementation in both directions; document algorithms and integrity limitations.

## Skill, eye and execute functions

These are proposed interfaces to implement, not commands available today. Apply the [shared function contract](00-function-contract.md). Each interface must be usable from a person's shell and by an AI using equivalent structured input/output.

- [ ] **pending — Skill:** Provide `pfa-sign help encryption` and an agent-readable local `encryption` skill/reference covering prerequisites, exact examples, schemas, safety, failures and the eye/execute workflow.
- [ ] **pending — Eye:** Provide `pfa-sign crypto preview INPUT --operation OP`: show recipient public-certificate fingerprints, key usages, format, algorithm, output and whether an appropriate key is available without decrypting. Produce readable text and equivalent versioned JSON; identify unknowns and disclose local/network effects.
- [ ] **pending — Execute:** Provide `pfa-sign crypto execute --plan PLAN`: encrypt for the selected recipients or decrypt with the selected key, writing the authorized output without overwrite. Bind consequential changes to the reviewed inputs and options; report actual results, not the preview.
- [ ] **pending — Prove all three:** Test the documented skill examples, human and agent interfaces, useful preview and execution, failure output, and absence of forbidden preview effects. Record exact commands, fixtures and results.

## Detailed implementation plan

**File boundaries and ownership:** `operations/crypto.py` owns recipient and output policy; `adapters/cms_encryption.py` handles certificate/key-provider and envelope encoding; `tests/test_encryption.py` uses disposable keys and local fixtures. Shared contract types and schema belong to [the architecture plan](00-implementation-plan.md), not vendor adapters.

**Sequence and data flow:** Preview verifies public recipient certificate fingerprints, key usages, expiry and chosen algorithm; decryption preview inspects envelope metadata but never decrypts. Execute rechecks selected recipients/key and destination, then encrypts or decrypts with a token-held encryption key. Separate any confidentiality result from integrity/authentication guarantees.

**Human and AI example:** `pfa-sign crypto preview sample.txt --operation encrypt --recipient recipient.cer --output sample.p7m --plan-out plan.json`; `pfa-sign crypto execute --plan plan.json`. File extension is illustrative until DigiSigner format is established. CLI text and versioned JSON must carry the same facts; expose equivalent local skill instructions and, after slice 11 exists, an MCP mapping.

**Acceptance-to-test map:** Two-recipient round trip → each authorized key decrypts; unrelated key → failure; tampered envelope → fail or explicitly report absence of authenticated integrity for the chosen format; wrong usage/expired certificate and output collision → reject. Compare format with DigiSigner. Add automated tests where feasible; preserve redacted commands and result evidence in the change record.

**Risk and rollback:** Never overwrite original plaintext/ciphertext; remove only operation-created temporary files, respecting user recovery requirements. Rollback disables the feature and leaves artifacts intact.

**Unresolved evidence / required capabilities:** Availability of a distinct encryption certificate and token private key, interoperable authenticated format and recipient trust policy require evidence.

## Evaluation and evidence

Record certificate type, format, fixture provenance and cross-tool results. Tests must not disclose plaintext or credentials. Apply adversarial code review.

## Stop conditions and decisions

Stop when a suitable encryption key or interoperable algorithm is absent; never fall back silently to weaker encryption. [OpenSSL CMS](https://docs.openssl.org/master/man1/openssl-cms/); [DigiSign encryption](https://www-dr.digisign.ro/produse-servicii/certificate-criptare/).
