# Local MCP server for agent workflows

**Goal:** A local MCP server exposes appropriately scoped signing and verification tools without exposing the PIN.

**System:** Review the current MCP specification and host capabilities, implement a local integration, then test permissions and failure semantics. Shared constraints and states are in [README](README.md).

**Dependencies:** [Verification](01-pdf-verification.md), [certificate discovery](08-certificates.md) and [CLI results](10-cli-audit.md); format tools depend on their respective slices.

## Checklist

- [ ] **pending** — Design local transport, server lifecycle, tool schemas, file boundaries and approval model using the current official MCP specification; document host enforcement limits.
- [ ] **pending** — Expose inspect, verify and explicit document-specific signing backed by the CLI/library; do not expose stored PIN retrieval or unrestricted shell execution.
- [ ] **pending** — Bind each sign request to reviewed bytes/hash, output destination, certificate fingerprint and operation; preserve user authorization for each consequential signature.
- [ ] **pending** — Test prompt injection in PDFs, invalid paths, symlink escapes, changed files, concurrent calls, cancellation, restarts and malformed MCP requests.
- [ ] **pending** — Demonstrate a local host integration with disposable fixtures and a specifically authorized token test; distinguish application confirmation from an OS security boundary.

## Skill, eye and execute functions

These are proposed interfaces to implement, not commands available today. Apply the [shared function contract](00-function-contract.md). Each interface must be usable from a person's shell and by an AI using equivalent structured input/output.

- [ ] **pending — Skill:** Provide `pfa-sign help mcp` and an agent-readable local `mcp` skill/reference covering prerequisites, exact examples, schemas, safety, failures and the eye/execute workflow.
- [ ] **pending — Eye:** Provide `pfa-sign mcp inspect --tool TOOL`: show tool schema, parameters, read/write hints, host availability, requested paths, side effects and authorization requirements without invoking a signing tool. Produce readable text and equivalent versioned JSON; identify unknowns and disclose local/network effects.
- [ ] **pending — Execute:** Provide `pfa-sign mcp execute --plan PLAN`: invoke the selected exposed operation through the host with a matching reviewed plan and return structured status; hints alone are not authorization. Bind consequential changes to the reviewed inputs and options; report actual results, not the preview.
- [ ] **pending — Prove all three:** Test the documented skill examples, human and agent interfaces, useful preview and execution, failure output, and absence of forbidden preview effects. Record exact commands, fixtures and results.

## Detailed implementation plan

**File boundaries and ownership:** `mcp_server.py` owns MCP transport and schema translation; `operations/` owns all policy and uses the same service as CLI; `tests/test_mcp_contract.py` runs a local host and adversarial protocol fixtures. Shared contract types and schema belong to [the architecture plan](00-implementation-plan.md), not vendor adapters.

**Sequence and data flow:** Expose skill guidance through documented MCP resources or prompts and eye/execute as narrowly scoped tools. Validate paths and schemas, delegate to the same application service, and return the shared envelope. For signing, check that the host/user authorized the specific reviewed plan; never treat an MCP readOnlyHint or plan digest as a security boundary.

**Human and AI example:** Inspect tool metadata for `pdf_sign_preview`; call it with `{input_path, output_path, options}`; inspect its returned canonical plan and pass that plan to `pdf_sign_execute` as `{plan}` only when the user has authorized the exact document. The server validates the plan and digest on execution; the client owns the returned plan, so no undisclosed server-side persistence or host-specific plan ID is assumed. Tool names are design proposals, not installed tools. CLI text and versioned JSON must carry the same facts; expose equivalent local skill instructions and, after slice 11 exists, an MCP mapping.

**Acceptance-to-test map:** Read-only tool causes no signature or persistent writes; forged/stale plan, changed source, unauthorized host call, path escape and malformed JSON → rejected; repeated request after unknown completion → no silent retry; valid disposable fixture → CLI/MCP equivalent outcomes and local host receipt. Add automated tests where feasible; preserve redacted commands and result evidence in the change record.

**Risk and rollback:** Disable or uninstall only the server adapter; preserve CLI, credentials, plans and user files. Do not start a network listener or expose a remote service by default.

**Unresolved evidence / required capabilities:** Determine the selected MCP host’s actual approval and plan-storage capabilities before promising enforcement. User-specific authorization and same-account access limitations remain explicit.

## Evaluation and evidence

Record schemas, host setup, test calls, observed authorization behavior and redacted outputs. Apply independent adversarial code review.

## Stop conditions and decisions

Stop signing if the host cannot establish required authorization; never claim an application prompt prevents same-account processes from accessing a saved PIN. [MCP specification](https://modelcontextprotocol.io/specification/latest).
