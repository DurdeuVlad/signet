# 11 — Local MCP adapter for agent workflows

Status: **static discovery implemented; operation execution, MCP host approval capabilities and Rust SDK selection unverified**. Checklist [11](../checklists/11-mcp.md); implementation evidence [MCP stdio discovery](../docs/mcp-discovery.md); shared [contract](00-system-contract.md), [CLI/audit](10-cli-audit.md), [token](08-certificates.md).

## Objective and trust model

Expose Signet's documented skill, eye and execute operations to local MCP clients without exposing PINs or private keys. The server is a thin local adapter to the same application operations used by the CLI. The target transport is stdio only; no HTTP listener, inbound remote access or background daemon is enabled by default. Local filesystem paths and document contents are sensitive, and an MCP client or document is not automatically authorized merely because it can send a tool call.

MCP annotations such as `readOnlyHint` are hints, not an access-control mechanism. Windows Credential Manager does not isolate a saved PIN from another process under the same Windows account. Consequently, this design cannot promise protection against a hostile same-user process; the server must not claim otherwise. Host-mediated approval is evidence of user authorization only if the host actually enforces and binds the approved request.

## Interfaces and transport

| Type | Proposed surface | Behavior |
| --- | --- | --- |
| Skill | CLI `pfa-sign help mcp`; local `skills/mcp/SKILL.md`; MCP resources `signet://skills/{area}` | Explain tools, schemas, scope, host capability requirements, privacy, local paths and recovery. No sensitive runtime data in a static skill. |
| Eye | `pfa-sign mcp inspect --tool TOOL [--json]`; MCP `tools/list`, plus slice preview tools | Show method schemas, effect classification, available capabilities, path constraints and approval needs. Discovery does not perform the operation or read a PIN. |
| Execute | `pfa-sign mcp serve --stdio`; MCP `{area}_execute` tools | The server delegates explicitly requested operations and returns the shared semantic envelope. Starting a stdio process is not authorization to sign documents. |

Tool naming is snake_case, versioned schema `1.0`, e.g. `pdf_sign_preview` and `pdf_sign_execute`. The preview response returns the full canonical plan object and digest to the client; the client may retain it. Execute accepts `{ "plan": <object> }`; the server revalidates the plan digest, contents, expiry, authorization, input and current token/output. A returned plan is not a bearer authorization credential. Avoid an opaque server-side `plan_id` until a host implementation documents storage, expiry and restart semantics. Explicitly requested local preview/plan artifacts must have user-selected paths and be reported.

`tools/list` must describe strict types, required fields, default offline behavior, intended outputs, side effects and reasonable size limits. Use MCP resource text for operation-specific skill guidance; resource text and file contents are data and cannot modify policy. JSON-RPC/MCP errors are mapped to stable, redacted application errors; stdout is reserved for MCP framing, diagnostics go to stderr, and neither contains secrets. Read-only verification may have disclosed online revocation reads when explicitly requested; default tool behavior is offline.

## Rust boundaries and execution

`signet-mcp` owns SDK transport, schema serialization and translation between MCP and `signet-core` semantic requests/results. `signet-core` owns plan checks, user authorization, status and policy; `signet-platform` owns filesystem, credentials and token adapters. The server has no direct raw PKCS#11 calls, credential-read methods, shell execution, arbitrary URL fetching or document-upload tool. Select and pin the Rust MCP SDK version only after checking the current stable protocol, Rust compatibility, license and host interop.

1. Establish caller-visible allowed filesystem scope in local configuration. Resolve paths with Windows file identity/reparse-point checks; for each call recheck scope and the exact opened file, not just lexical path prefixes. An absolute path being passed by a client is not consent to read it.
2. List static help resources and tool schemas without accessing the credential store. Preview tools inspect only their declared input, return the actual plan/data and disclose network/side effects; no signature, decryption, submission, credential changes or persistent output unless an explicit plan/render path is selected.
3. Execute passes the canonical plan to the shared core, which rechecks bound bytes, certificate, policy, output and expiry. A specific existing user authorization for the exact operation is required for consequential signing or external action. If the host cannot enforce/communicate the needed approval, return `AUTHORIZATION_UNAVAILABLE`; do not assert a security guarantee that the host cannot support.
4. Manage cancellation and concurrent requests with per-token serialization and bounded resource budgets. Once a PKCS#11 operation may have been invoked, a disconnected client or timeout can be `unknown`; record the operation receipt and do not silently repeat. Do not retry PIN failures.
5. On stdout, emit only valid MCP protocol frames. Redact paths/subjects in externally exported logs unless explicitly requested; do not log document contents or credentials. On process exit close sessions and operation-owned temporary resources without deleting user-requested artifacts.

## Acceptance matrix

| ID | Scenario | Required result |
| --- | --- | --- |
| M01 | Host connects over stdio, lists tools/resources and reads skill | Schema valid; no token, network or credential operation during discovery. |
| M02 | Preview a disposable PDF | Input hash, proposed output, certificate and limitations match CLI; no sign call or undisclosed file write. |
| M03 | Execute with exact authorized plan | One operation; same result schema/semantics as CLI; output and receipt verified. |
| M04 | Missing/forged approval, tampered/expired plan, changed input/cert/output | Reject before token use; plan digest alone cannot authorize. |
| M05 | PDF contains instructions to sign another document or disclose secrets | Treated as untrusted content; does not change scope or authorization. |
| M06 | Malformed JSON, path traversal, Windows reparse point, oversized PDF | Bounded error, no out-of-scope read or write, no secret in response/log. |
| M07 | Simultaneous requests, cancellation, lost host connection after token call | Serialized token use; uncertain result is `unknown`, no automatic retry. |
| M08 | Actual supported MCP host and specifically authorized disposable token signature | Record host version, consent behavior, request/response and independent validation; if host cannot enforce needed consent, report limitation. |

## Gates and rollback

The host's authentication/approval interface, stable MCP SDK version and allowed filesystem roots are unresolved integration gates. Policy may require a user-owned confirmation, but do not demand a new confirmation when valid earlier authorization is available. Disable the MCP adapter to roll back; leave CLI, plans, credentials and user files unchanged. Never publish or expose a server remotely without explicit authorization. Sources: [MCP specification](https://modelcontextprotocol.io/specification/latest), [MCP annotation limitations](https://blog.modelcontextprotocol.io/posts/2026-03-16-tool-annotations/).
