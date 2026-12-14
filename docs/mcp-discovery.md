# MCP stdio discovery

Status: implemented for local static discovery and the `pdf_verify_inspect`/`pdf_verify_run` verification tools, which return the same semantic envelope as the CLI. MCP execution of identity, signing, preview, audit, token, credential, or other document operations is not implemented. Token discovery is CLI-only and fixture-backed.

## Transport and protocol

`signet mcp serve --stdio` speaks newline-delimited JSON-RPC 2.0 over standard input and standard output using MCP protocol revision `2026-07-28`. It implements the modern per-request metadata form of MCP, not the legacy `initialize` handshake. A legacy `initialize` request receives a JSON-RPC error naming `2026-07-28` as the supported revision.

Every request must be one UTF-8 JSON object on one line and must include:

- `jsonrpc`: `"2.0"`
- `id`: a string or integer
- `method`: one of the implemented methods
- `params._meta."io.modelcontextprotocol/protocolVersion"`: `"2026-07-28"`
- `params._meta."io.modelcontextprotocol/clientCapabilities"`: an object, possibly empty

`io.modelcontextprotocol/clientInfo` is optional; when present it must contain string `name` and `version` fields. Example:

```json
{"jsonrpc":"2.0","id":"discover-1","method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"synthetic-host","version":"0.0"},"io.modelcontextprotocol/clientCapabilities":{}}}}
```

Implemented request methods are:

- `server/discover`
- `tools/list`
- `tools/call` for `signet_describe_contracts` with absent or empty `arguments`, plus `pdf_verify_inspect` and `pdf_verify_run` under the strict closed schemas advertised in `tools/list`
- `resources/list`
- `resources/read` for a listed URI

Only the parameter keys documented for the selected method are accepted. This server never paginates and never returns an input-required result, so any supplied `cursor`, `inputResponses` or `requestState` parameter is rejected rather than executed.

The server exposes one static discovery tool and these static Markdown resources:

- `signet://skills/mcp`
- `signet://skills/cli-results`

Resource content is embedded at compile time. Reading it does not open the documentation files or any other file at runtime.

## Current operation surface

The MCP server exposes `signet_describe_contracts` (static text) plus `pdf_verify_inspect` and `pdf_verify_run`, which execute read-only inspection/verification of a caller-supplied absolute local PDF path and return the exact CLI envelope. Inputs pass the local filesystem boundary (absolute ordinary local files only; reparse points, device and UNC paths rejected); evidence files are size-capped. `SIGNET_MCP_ALLOWED_ROOTS` may confine inputs to caller-configured roots — when unset, any boundary-valid local file is in scope, which is a documented limitation since an MCP-supplied path is not user consent. Offline verification performs no network activity; `online: true` opt-ins to bounded CRL retrieval only. The current CLI operations are `inspect-path`, `file hash`, `pdf parse-check`, `pdf inspect`, `document preview`, `pdf verify-integrity`, `pdf-sign preview`, `batch preview`, `token list`, `identity list`, `identity setup`, `doctor preview`, and `plan validate`, plus `help` and `version`. The Windows file-publication and batch-journal primitives are internal library components only. Operations other than the two verification tools are not invocable through MCP. `pdf inspect` is CLI-only signature-field metadata inspection, not cryptographic validation. `document preview` is CLI-only page-geometry inspection, not rendering. `pdf verify-integrity` verifies byte-range and CMS integrity, later-revision modifications, certificate-chain trust against explicit anchors and CRL/OCSP evidence; it is invocable both as a CLI operation and through `pdf_verify_run`. `pdf-sign preview` is CLI-only metadata validation, not visual rendering or signing. `batch preview` is CLI-only declared-input and destination review, not execution. `token list` is CLI-only synthetic-fixture discovery, not live token access. Signing, visual signature rendering, plan execution, output publication, batch execution, audit writing, live token access and network probing remain unimplemented through both MCP and the CLI; timestamp validation is not yet implemented. Private identity setup exists only as an interactive CLI catalog operation and is not invocable through MCP.

## Output, limits, and shutdown

Stdout contains only newline-delimited JSON-RPC response objects. Startup and normal operation produce no human stdout or stderr text. Input/output failures are reported as static diagnostics on stderr. Apart from the request ID required for correlation, error responses do not echo client identity, tool arguments, resource URIs, paths, document content, credentials, or secrets; the unsupported-version error includes a `requested` value only when it has the bounded `YYYY-MM-DD` protocol-version shape; otherwise it is replaced with `redacted-version`. JSON-RPC correlation IDs must be echoed by protocol, so callers must not place secrets in them.

One JSON message body is limited to 1,048,576 bytes excluding its newline delimiter. A larger or unterminated partial frame is rejected without being parsed or executed; the server emits one bounded JSON-RPC error if stdout is available and exits 2 because framing is not trustworthy. Structurally malformed complete frames receive JSON-RPC errors and the server may continue with later newline-delimited frames. EOF at a frame boundary exits 0. JSON-RPC batch arrays and client response objects are invalid input. Notifications are valid only as one-way messages and receive no response; this implementation does not need them for static discovery. Numeric request IDs must fit the signed or unsigned 64-bit integer range representable by `serde_json`; interoperable clients can use string IDs when they need a larger correlation space.

## Security boundary and limitations

Discovery responses and the static catalog are compiled-in public data. The implemented MCP methods never access a token, PIN or credential store, never return document contents, and do not write files or persist state. The verification tools do read caller-selected filesystem paths through the local boundary (optionally confined by `SIGNET_MCP_ALLOWED_ROOTS`), and `pdf_verify_run` performs bounded certificate-derived network reads only when `online` is explicitly true; offline is the zero-network default. The `windows-sys` credential, PKCS#11, and networking APIs are not used by this module.

The catalog is descriptive, not authorization. Listing a CLI operation does not make it invocable through MCP. Tool annotations are hints, not access control. No third-party MCP host interoperability test has been performed; conformance is currently evidenced by subprocess protocol tests against the documented `2026-07-28` shapes, not by a named host. JSON-RPC requires `id: null` when a request ID cannot be determined, while the current MCP schema text leaves this case ambiguous; this implementation follows JSON-RPC for malformed input.
