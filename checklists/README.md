# DigiSigner parity checklists

Each linked file is an independent functional slice for both human and AI implementers. These are plans, not a claim that the features are complete. All unchecked items are pending.

## Three function types

Every slice specifies **skill functions** (instructions and examples), **eye functions** (read, inspect and preview), and **execute functions** (perform the requested operation). See the [shared function contract](00-function-contract.md) for precise behavior, input/output conventions and verification. Each slice must work through a human-readable CLI and a documented machine-readable interface; an MCP surface is addressed in its own checklist. Names are proposed interfaces, not existing commands.

The [implementation architecture and delivery plan](00-implementation-plan.md) describes the earlier Python-oriented proposal; its Python file paths are superseded by the [Rust subsystem specifications](../rust-specs/README.md), which define the current implementation direction. Each checklist retains its functional requirements and evidence gates.

## Baseline

- The installed `pfa-sign` uses Windows Credential Manager and SafeNet PKCS#11. A live eToken signed one disposable PDF with an invisible PAdES-style signature.
- Independent validation found intact cryptography; the revocation-enabled check failed. A check with revocation disabled passed, which does not establish full validity. A PDF reader has not independently validated the result.
- At checklist creation, the Windows installed copy and workspace source matched. Any process under the same Windows account may access the saved PIN.

## Functional slices

- [PDF verification and revocation](01-pdf-verification.md)
- [PDF signature appearance and multiple signers](02-pdf-appearance.md)
- [Trusted timestamps and long-term validation](03-timestamps.md)
- [P7M and P7S signing and validation](04-cms-p7.md)
- [XML signing and validation](05-xml.md)
- [Certificate-based encryption and decryption](06-encryption.md)
- [Batch and folder signing](07-batch.md)
- [Token and certificate discovery](08-certificates.md)
- [Certificate renewal](09-renewal.md)
- [Agent-facing CLI and audit](10-cli-audit.md)
- [Local MCP server](11-mcp.md)
- [PDF preview and review](12-preview.md)
- [Settings and diagnostics](13-diagnostics.md)
- [Installation and updates](14-installation.md)

## Dependencies and scope

Start with verification and certificate discovery. Appearance and timestamps depend on verification. Structured CLI results support MCP and batching. Other slices can proceed once their listed dependencies are satisfied; ordering is guidance, not authorization to sign or submit documents.

The DigiSigner parity research is based on the [DigiSigner ONE manual, version 1.4.1](https://digisign.ro/uploads/Manual-de-utilizare-DigiSigner-One-Q2-2015.pdf), [current DigiSign instructions](https://digisign.ro/suport/instructiuni/) and [multiple-signature options](https://digisign.ro/produse-servicii/semnare-multipla/). The manual may not cover every behavior of the installed version. MCP, audit and installation are additional agent-readiness slices. Exact formats, timestamp access, renewal automation and recipient acceptance require verification.

Every checklist uses Flux states: `pending`, `active`, `done`, `blocked`, `failed`, `skipped-with-reason`, and `needs-decision`. An item becomes done only with evidence. During implementation, inspect and apply applicable project instructions, use the adversarial review skill for code changes, and use an independent read-only auditor for meaningful or high-risk work.

**Shared constraints:** Never expose a PIN in chat, arguments, logs or plaintext files; keep private keys on the token. Keep personal drafts and scans out of the repository. Use disposable fixtures for tests. Do not sign official documents, submit forms, upload private files, buy services, publish, push, deploy or perform destructive actions without explicit authorization. Do not disable trust or revocation checks to claim full validity. Classify failures before retrying; ask only about consequential user-owned decisions or genuine blockers.
