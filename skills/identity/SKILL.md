---
name: identity
description: Manage signet named identities and understand PIN/recovery reality — private local catalog, interactive-only setup, no PIN storage ever. Use when working with signet identity commands, understanding what identity means in signet, or assessing what agents can and cannot see.
---

# Identity, PIN and recovery with signet

Identity in signet is a **local private catalog of named identity hints**
— names you assign to certificates you control, kept on your machine for
your own selection convenience. It is not an account system, not a cloud
identity, and never a store of secret material.

## Commands — verified against the binary

```
signet identity list [--json]     # read the local catalog hints
signet identity setup             # interactive-only catalog creation
```

`identity list` succeeds with `warning=catalog-hints-not-authorization` —
the warning is permanent and deliberate: **a catalog entry is a hint, never
evidence of possession, control, or authorization**. Listing a name proves
nothing about whether you hold the key.

`identity setup` is **interactive-only by design**: non-interactive
invocation fails closed. Identity creation involves choices a human must
make with full attention — no script or agent may drive it.

## PIN reality — read this before anything else

- signet **never stores PINs**. There is no PIN storage anywhere in the
  design — not in the catalog, not in configuration, not in audit records.
- Token operations requiring PIN entry happen at the token's own prompt,
  in the token's own session, when live token support exists. Today, live
  PKCS#11 access is not implemented — `token list` without a fixture fails
  closed with `live-token-discovery-unsupported` (exit 6).
- Anything claiming signet saved, cached, or can auto-enter a PIN is wrong.
  If you find such a claim anywhere, report it as a defect.

## Recovery reality

Because nothing secret is stored, recovery is correspondingly simple:

- **Lost catalog** — rebuild it with `identity setup`. You lose only the
  convenience names, never any key or capability: the certificates live
  on their tokens, not in signet.
- **Forgotten PIN** — signet cannot help because signet never had it.
  PIN recovery is the token provider's own procedure, through their
  official channel. This is a deliberate boundary, not a gap.
- **Locked token** — same answer: provider procedure only. signet has
  no PIN-reset or token-unlock capability and never will silently acquire
  one.

## Agent boundary

Agents using signet can list catalog hints but must treat them as
meaningless for authorization. Agents cannot drive identity setup
(interactive-only enforcement), cannot access tokens (live access
unimplemented, fixtures are test-only), and never see PIN material
because none exists anywhere in the system.
