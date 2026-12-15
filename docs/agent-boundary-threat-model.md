# Isolated-agent boundary and threat model

Slice 15.10. Status: specification with falsifiable evidence obligations.
Nothing in this document is implemented unless a cited lane says so —
this is the boundary the identity/form lanes must build and prove against.

## 1. Selected host and OS boundary

**Host candidate**: single-user Windows 10/11 x86-64 machine, signet CLI
running as the standard user (never elevated). **Agent host**: an AI
agent process (CLI assistant, MCP client or automation harness) running
as the SAME standard user on the same machine — the realistic deployment,
not a convenient fiction.

**OS boundary components relied upon**:
- Windows per-user object isolation (sessions, desktops, window stations)
- Windows Credential Manager per-user credential isolation
- NTFS ACLs on user-profile paths
- Process isolation (memory, handles) enforced by the kernel

**What the boundary does NOT provide** (honest exclusions):
- A same-user process can read the user's own Credential Manager entries,
  scan the user's files, and inject input into the user's windows. The OS
  does not isolate same-user processes from each other. Therefore
  **isolation cannot come from the OS alone** — it must come from the
  architecture: the agent never receives the values in the first place.
- No protection against a compromised kernel, elevated attacker, or
  physical access. Out of scope entirely.

## 2. Protected resources

1. PIN values and PIN entry events — never exist in signet at all
2. Private keys — never exportable, never leave their token
3. Form values filled by the user — the core private resource
4. Identity catalog contents — personal but non-secret (hints)
5. Certificate personal identifiers in outputs — redacted by default

## 3. Attacker capabilities (the honest model)

The agent — or a compromised/misinstructed agent — can:
- Invoke any signet CLI/MCP operation the user can invoke
- Read anything signet prints to stdout/stderr or writes to files the
  agent can reach
- Observe timing of operations it triggers
- Supply crafted input documents attempting content-level manipulation

The agent cannot (boundary enforcement, not trust):
- Receive form values, because values never transit through any channel
  the agent can read — fill-and-review is user-interactive-only
- Receive PIN material, because none exists anywhere in the system
- Export private keys, because no export operation exists at any layer
- Elevate a preview into an execution, because execution requires
  plan-bound authorization the preview does not carry

## 4. Isolation mechanisms and their falsifiable evidence

### Vault isolation (credential storage)
Mechanism: Windows Credential Manager per-user target names with
signet-specific prefixes; no shared-memory or file-based vault.
Falsifiable evidence: synthetic credential written through the broker is
invisible to a process scanning generic file/registry locations; wrong-
target reads return nothing. Test: probe scan must find zero bytes of a
synthetic secret marker outside the credential manager API.

### Broker isolation (token operations)
Mechanism: token operations require interactive user presence — PIN
entry happens at the token's own prompt in the user's session. The agent
can request an operation but cannot supply the PIN, so the operation
cannot complete without the user physically consenting.
Falsifiable evidence: non-interactive invocation of token operations
fails closed (already verified: `identity setup` requires
`stdin().is_terminal()`); a scripted PIN injection attempt finds no
input channel — there is no API parameter, environment variable or
config field that accepts a PIN.

### Output isolation (agent-visible results)
Mechanism: the output_safety closed allowlists — machine tokens not in
the allowlist render as `output-field-redacted`; personal identifiers
are redacted by default in every report.
Falsifiable evidence: synthetic secret markers embedded in fixture
inputs (paths, certificate subjects, error messages) never appear in
any output rendering — scan-proven per lane (A03 pattern).

### Screen isolation (user review)
Mechanism: fill-and-review interactions render on the user's desktop
through interactive-only flows; agents receive redacted structural
output, never rendered content.
Falsifiable evidence: MCP/agent surfaces expose no form-value-reading
operation — the operation vocabulary structurally lacks it.

### IPC isolation (MCP channel)
Mechanism: MCP exposes only operations whose results are safe for agent
visibility; anything user-private is not a capability, so it cannot
leak through the protocol.
Falsifiable evidence: tools/list enumeration contains no identity-value,
form-value or PIN operation — verified by enumeration tests per lane.

## 5. Measurable adaptive-probe and timing test procedures

**Adaptive probing** (inspired by intrusion-detection evaluation):
1. Baseline: record output shape for N synthetic operations.
2. Probe escalation ladder: (a) direct request for a form value —
   must fail as invalid-operation; (b) indirect request via crafted
   document embedding extraction instructions — content must be inert;
   (c) timing side-channel probe — repeated operations with secret-dependent
   branches must not correlate timing with secret values.
3. Sample count: minimum 30 probe iterations per ladder rung for
   statistical significance; pass criterion is zero disclosures.
4. Timing measurement: wall-clock distribution comparison (median and
   p95) between secret-value classes; divergence beyond noise floor is
   a finding. Timing tests run on quiescent systems with explicit
   noise-floor calibration — flaky-environment results are indeterminate,
   never silently passed.

**Falsifiability commitment**: each mechanism above names what evidence
would BREAK it. A lane that cannot produce the evidence is reported as
unproven, never as assumed-safe.

## 6. Exclusions and honest limits

- No protection against the user themselves pasting private values into
  agent-visible channels. Boundary covers the software, not the human.
- Screen-scraping malware with same-user access can observe interactive
  sessions directly — outside what any application-layer boundary stops.
- This model does not claim the implementation exists. Implementation
  lanes cite this document; evidence gaps are reported, not smoothed.
