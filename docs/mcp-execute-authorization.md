# MCP execute authorization contract

Slice 11.04. Present state: the MCP surface exposes only read-only tools
(`pdf_verify_inspect`, `pdf_verify_run`, `identity_list`,
`identity_token_preview`, `signet_describe_contracts`). No execute-shaped
tool exists. Unauthorized execution is therefore impossible by
construction — there is nothing to execute through. This document is the
binding contract any future execute exposure must satisfy before merge,
and tests/mcp_execute_authorization.rs is its enforcement gate.

## Present enforcement — structural absence, proven live

Any plausible execute-shaped request (`pdf_sign_run`, `cms_sign_execute`,
`encrypt_execute`, …) is refused with tool-not-found BEFORE any
filesystem or token access. Verified live through the real MCP session
in the test suite: refusal is at the dispatch boundary, not inside
machinery.

## The contract for any future execute tool

An execute-shaped MCP tool (anything that signs, encrypts, fills, writes
or installs) MUST implement all of the following, and the compliance
gate test fails the build if it does not:

1. **Exact approval binding** — the call carries an approval reference
   bound byte-exactly to the preview/plan it authorizes (content hash
   of the plan plus the exact target). Forged, missing, stale or
   changed-source approval fails BEFORE any token use — never after.
2. **Delegation once** — one exact authorized request delegates exactly
   once to the shared service implementation the CLI uses. No parallel
   reimplementation of execution inside the MCP layer.
3. **Interactive approval origin** — approval originates from the human
   in an interactive session (the CLI approval flow); an MCP host cannot
   mint approval. The tool verifies, never creates.
4. **Unsupported-host honesty** — when the host or environment cannot
   supply the interactive approval chain, the tool reports
   authorization-unavailable as a structured result. It never degrades
   to unauthenticated execution.
5. **Fail closed** — every malformed, replayed or ambiguous authorization
   input is a refusal. There is no default-permit path.

## Compliance gate

tests/mcp_execute_authorization.rs scans src/mcp.rs: if any
execute-shaped tool definition appears, the scan requires the approval
machinery strings above to be present in the same surface, failing the
build otherwise. This makes silent unauthorized execute exposure
unmergeable — the contract is enforced by CI, not by memory.
