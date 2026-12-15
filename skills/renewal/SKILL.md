---
name: renewal
description: Assess certificate expiry and reach the renewal provider safely with signet — offline expiry preview, sourced provider instructions, validated handoff, post-renewal comparison. Use when checking certificate expiry, interpreting renewal eligibility, or deciding what a renewal flow can and cannot claim.
---

# Certificate renewal with signet

Renewal is a **user-driven provider interaction** that signet can prepare,
assess and hand off — never perform or verify. The strongest truthful outcome
of any handoff is `handoff_required`: what happens on the provider's page is
outside every boundary this software controls. `completed_verified` does not
exist in the outcome vocabulary, by design.

## What exists and what it proves

The renewal machinery is implemented and instrumented at library level
(PR chain for milestone 09). Evidence lives in `tests/renewal_preview.rs`,
`tests/renewal_guidance.rs`, `tests/renewal_handoff.rs`,
`tests/cert_compare.rs` — every claim below is exercised there.

**Expiry preview** (`renewal_preview`):
- Accurate UTC expiry calculation before, within and beyond the configured
  policy window (R01: test certificates at all three positions).
- `eligibility` is always `unknown` offline: even fresh provider rules cannot
  establish entitlement, identity standing or provider-side account state.
  The basis string says exactly why.
- Zero side effects — no network, browser, token session or persistent write;
  attestations are asserted fields, not implications.

**Sourced provider instructions** (`ProviderGuidance`):
- Guidance is a locally versioned statement carrying provider, source URL,
  retrieval date and computed age. A rule without its date is no rule at all.
- Staleness is explicit: age beyond the freshness window marks
  `possibly_stale` — past rules or prices are never presented as current.
- Explicit online lookup only ever **discloses** the endpoint (`performed`
  is structurally false); the module holds no networking machinery at all,
  proven by source scan. Nothing is sent: no identity scan, PIN, payment or
  certificate details — the disclosure carries a bare URL.

**Provider handoff** (`renewal_handoff`):
- The only path to the provider is a validated, unexpired plan binding the
  exact official URL (`https://digisign.ro/` or strict paths beneath).
- Everything rejectable rejects BEFORE browser action — malformed schema,
  expired validity window (boundary-inclusive), non-provider URLs including
  suffix lookalikes (`digisign.ro.evil.example`), userinfo tricks
  (`digisign.ro@evil.example`) and cleartext `http`. Instrumented proof:
  zero launches across the invalid-plan matrix (R04).
- Even a successful browser handoff reports `handoff_required` with
  `renewal_completed` and `certificate_replaced` asserted false (R05).

**Post-renewal comparison** (`cert_compare`):
- Old and replacement certificates display public differences side by side:
  SHA-256 fingerprint, validity endpoints, issuer, subject, serial (R06).
- A comparison against identical bytes reports no-change — the report cannot
  celebrate a renewal that did not happen.
- The module is structurally inert: no deletion, replacement, certificate
  store or token machinery exists (source-scan proven). It can never silently
  replace a signing identity or delete the old certificate.

## Limits — read before relying on this

- **No real renewal has ever been performed** (R07). It remains untested
  until separately authorized with a real provider interaction. Do not infer
  provider-procedure correctness from anything here.
- The bundled provider statement is conservative by construction: it
  identifies the official channel and directs verification — it does not
  assert procedure, price, entitlement or timeline because none was verified
  beyond the channel itself.
- Eligibility is never established offline. `eligibility=unknown` is the
  correct, honest answer — treat any system claiming otherwise with suspicion.
- Certificate validity uses second precision: a renewal moments apart may
  show identical validity windows unless generation instants cross a second
  boundary (documented in the comparison tests).
- A CLI surface for renewal operations is pending; the evidenced surface is
  the library API. This document will be updated when the CLI merges.

## Inputs, outputs and failure behavior

**Preview input** — certificate DER bytes plus optional provider-rules
snapshot (retrieval epoch mandatory) and capture instant. Output:
`RenewalPreview` — expiry state (`expired` / `expiring-within-window` /
`valid-beyond-window`), signed days remaining, provider-rules freshness
(`current` / `stale` / `unavailable`), always-`unknown` eligibility with
its basis string, sourced guidance with age, and false attestations for
network/browser/token/write. Malformed certificate input rejects
`certificate-malformed` — nothing is inferred.

**Handoff input** — a `HandoffPlan` (schema 1.0): certificate SHA-256,
exact provider URL, validity deadline. Failure vocabulary:

- `handoff-plan-malformed` — wrong schema or unparseable plan. Recovery:
  regenerate the plan; never hand-edit.
- `handoff-plan-expired` — validity deadline passed (boundary-inclusive).
  Recovery: produce a fresh preview and plan; do not extend deadlines
  manually.
- `handoff-non-provider-url` — URL fails origin-exact validation,
  including lookalikes and userinfo tricks. Recovery: use the official
  `https://digisign.ro/` origin or strict paths beneath it.
- `handoff-launch-failed` — the browser launch itself failed. Recovery:
  open the URL manually; the handoff outcome is unchanged
  (`handoff_required` either way — never assume completion).

**Comparison input** — two certificate DER byte strings. Output:
side-by-side public differences (fingerprint, validity endpoints,
issuer, subject, serial), `certificates_differ`, `validity_extended`,
`identity_visible_change`. Malformed input on either side rejects
`certificate-malformed`. Identical inputs honestly report no-change —
use this to detect a renewal that did not actually happen.

## Recovery invariants

- Nothing retries automatically anywhere in this surface. Every failure
  is terminal for that invocation and safe to re-derive from scratch.
- No state persists between operations — there is nothing to corrupt,
  and nothing to clean up after a failure.
- A handoff that already launched the browser cannot be un-launched;
  the truthful outcome remains `handoff_required` and the user completes
  or abandons the provider interaction themselves.
