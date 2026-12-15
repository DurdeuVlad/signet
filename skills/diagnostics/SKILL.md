---
name: diagnostics
description: Interpret signet doctor preview output — proposed environment checks with explicit side-effect attestations. Use when diagnosing token, certificate, clock or trust-source problems, or deciding what a doctor result does and does not establish.
---

# Diagnostics with signet

`doctor preview` **proposes** environment diagnostics without running any of
them. Every check is reported as `proposed-not-run` with `indeterminate`
readiness: the preview's purpose is to show exactly what a run *would*
observe, what data would leave the machine, and what side effects it would
have — before anything happens. Running diagnostics is not implemented in
this build; there is no execution mode.

## Command

```
signet doctor preview [--offline] [--checks LIST] [--network-target URL]... [--json]
```

- No flags: all six checks proposed — `pkcs11-module`, `token-visibility`,
  `certificate-selection`, `clock`, `trust-source`, `output-directory`.
- `--checks clock,trust-source` restricts the proposal to the named ids.
  Unknown check ids reject: exit 2, `invalid`, `invalid-arguments`.
- `--network-target URL` adds a connectivity proposal for that destination.
  Adding it **contacts nothing** — network authorization remains
  `separate-online-opt-in-required` in the output.

## Reading the result — the attestation block first

Every successful preview leads with honest negative attestations, verified in
this build:

```json
{"checks_run":false,"network_mode":"offline-default","network_contact":false,
 "network_authorization":"separate-online-opt-in-required","token_access":false,
 "token_login":false,"browser_launch":false,"persistent_write":false}
```

If any of these is ever true in a preview, treat it as a defect. Per check:
`id`, `kind` (local/network), `state` (always `proposed-not-run`),
`description` of the observation, `data_sent` (what would leave the machine —
for local checks, `none outside the local machine`), `target`, and the side
effects a real run would have.

## Verified examples (this build)

```
> signet doctor preview --json
exit 0 — six checks proposed, checks_run false, every attestation false

> signet doctor preview --checks clock,trust-source --json
exit 0 — exactly those two checks proposed

> signet doctor preview --network-target https://example.test --json
exit 0 — network contact false; the target appears only as a proposal

> signet doctor preview --checks bogus-check --json
exit 2 — "status":"invalid","error":{"code":"invalid-arguments",…}
```

## What diagnostics cannot tell you

A preview establishes nothing about the actual environment: not whether the
token is inserted, not whether the PKCS#11 module exists, not whether the
clock is correct. `indeterminate` readiness is the honest answer to every
such question at preview time. Do not use doctor output as evidence of a
working signing environment — it is a review artifact for what a diagnostic
run *would* inspect, useful for deciding whether to authorize one.

## Effect boundaries

No token access, no login, no network contact, no browser launch, no writes —
asserted in the output itself rather than implied. Diagnostics never require
or accept PINs, certificates with personal data, or document contents.
