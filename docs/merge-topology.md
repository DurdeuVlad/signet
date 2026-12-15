# Merge topology and flush playbook

Operational map for merging the campaign's open PR queue once GitHub
Actions billing clears. Every lane is locally verified; nothing merges
while Actions fail at startup. This document is the ordering and
conflict-expectation reference for that event. It is maintenance
documentation, not a specification.

## Merge algorithm

Repeat until the queue is empty:

1. Merge any PR whose base is `main` (independent lane), oldest first.
2. After each merge, retarget chained PRs whose base branch just
   merged: `gh pr edit <pr> --base main` — the chain collapses one
   level. If the retargeted diff becomes empty, the content is already
   in and the PR closes as redundant.
3. Resolve conflicts at chain joints in favor of UNION: independent
   lanes rarely conflict; chain joints conflict predictably at the
   known collision surfaces listed below.
4. After each merge batch, run the full workspace regression on the
   result and require zero failures before continuing. The honest
   count method: `cargo test --workspace` full output — never trust a
   truncated sum, and treat any `FAILED` line as a stop condition.

## Chain inventory (base relationships as of writing)

Independent lanes merge in any order. Chains must merge parent-first:

- Encryption core: `main <- #266 (46-encrypt) <- #267 (47-decrypt) <- #268 (48-integrity) <- #269 (49-interop)`
- Crypto CLI/MCP flagship: `main <- #276 <- #277 <- #278 <- #279 <- #280 <- #281` (branches chain even though PR bases show main — verify ancestry with `git merge-base --is-ancestor` before relying on it)
- Crypto preview foundation: `#249 (45-encpreview)` independent; consumed by #276's integration merge
- MCP host stack: `main <- #261 (89-mcphost) <- #270 (121-identitymcp) <- #282 (95-previewmcp) <- #284 (101-doctormcp)`
- Form cluster: `main <- #262 (115) <- #263 (116) <- #264 (117) <- #265 (118) <- #286 (125-A) <- #287 (125-B1) <- #288 (125-B2)`
- Install stack: `main <- #253 (103) <- #254 (104) <- #255 (105) <- #256 (106) <- #258 (80-preservation)`
- Timestamp stack: `#235 (21) <- #236 (22)`; `#234`, `#237`, `#238` independent
- Audit stack: `#229 (78) <- #230 <- #242 (79)`
- Renewal: `#234 (72) <- #239 (73)`
- Everything else: independent, base `main`

## Known collision surfaces

- `src/mcp.rs` — every MCP lane touches tool definitions, dispatch and
  the serve loop. Union-merge definitions and dispatch arms; keep one
  session/scope implementation. Lanes: #261, #270, #282, #284 and all
  future exposure PRs.
- `tests/mcp_verify.rs` — the exact-inventory test is order-sensitive.
  At every union the inventory list must include ALL merged tools in
  the exact order the merged `tool_definitions()` emits them. Expect
  this test to fail after each MCP union until the contract is updated;
  that failure is the test doing its job.
- `src/output_safety.rs` — OPERATIONS/REASONS/WARNINGS arrays union
  alphabetically-ish; duplicates collapse.
- `src/result.rs` — ResultData variants and both render matches union;
  text and JSON arms must stay in matching sections (a splice error
  once placed a JSON arm in the text section).
- `src/main.rs` — parse gates and dispatch arms union; verify no parse
  gate was mangled by checking that every verb's cli.rs tests pass.
- `src/lib.rs` — pure module-list union.

## Regression-count honesty rule

Truncated counting once hid a real 3-test regression behind a green-
looking total. The aggregation must count ALL `test result` lines,
sum passed/failed, and independently grep for `FAILED` — zero required.
Record the honest total in the merge commit or PR body.

## Hardware-blocked lanes — never fabricate

#9, #17, #57 require physical token hardware. They stay open with
honest blocked status regardless of flush progress.
