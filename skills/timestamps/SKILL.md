---
name: timestamps
description: Assess timestamp readiness and interpret timestamp evidence with signet — offline endpoint/planning discipline, RFC 3161 validation layers, request execution without silent downgrade. Use when working with timestamp plans, TSA responses, or interpreting what timestamped evidence does and does not prove.
---

# Timestamps with signet

A timestamp is evidence only when every layer validates: token signature,
imprint binding to the exact data, nonce echoing the request, and signer
authorization as a TSA. There is no partial timestamp and no silent
downgrade — anything less than full validation is failure. Never treat a
timestamp as legal authority, trust, or filing acceptance; it attests a
time assertion by an authorized party and nothing more.

## Commands and surfaces

`pfa-sign timestamp preview INPUT --profile P --tsa URL [--output O]`
(implementation in milestone-03 PR chain) — offline readiness inspection:
zero network, zero writes unless `--output` is explicitly given. Endpoint
discipline is enforced at preview time: cleartext HTTP rejected,
credentials-in-URL rejected distinctly, loopback flagged. TSA certificate
binding is honestly `unknown` offline — a preview never invents it.

Library machinery (evidenced in tests/timestamp_validate.rs and
tests/timestamp_request.rs):

- `validate_timestamp_token` — layered RFC 3161 validation. Each layer
  rejects distinctly: altered data (imprint), wrong nonce, unauthorized
  TSA, malformed token. TSA authorization is always caller-supplied
  certificate fingerprints — there is no implicit trust.
- `execute_timestamp_request` — validated-plan execution. Everything
  rejectable (stale plan, boundary expiry, data mismatch, wrong schema)
  rejects BEFORE the transport is invoked. The transport receives only
  the plan's exact endpoint — a changed endpoint cannot be used.

## Reading validation output

- `timestamp-signature-or-imprint-invalid` — the token's signature is
  wrong OR the data you supplied is not what was timestamped. These are
  deliberately indistinguishable: both mean the evidence does not bind
  to your bytes.
- `timestamp-nonce-mismatch` — the response does not echo your request's
  nonce. Treat as a possible replay or wrong-response substitution.
- `timestamp-tsa-unauthorized` — cryptographically valid but the signer
  is not in your authorized set. Validity and authorization are separate
  layers by design.
- `ts-request-no-token` / `ts-request-response-invalid` — the transport
  produced nothing usable. Never retry-and-assume: the correct action is
  a fresh request with a fresh nonce.

## Limits — read before relying on this

- No live TSA interaction has ever been performed; entitlement is
  unknown (docs/tsa-provider-evidence.md). Cross-tool cryptographic
  interoperability IS evidenced through openssl-generated fixtures.
- HTTPS POST production transport does not exist yet — disclosed gap.
- A timestamp proves a TSA asserted a time for exact bytes. It does not
  prove the bytes are trustworthy, the signer is legitimate beyond your
  authorization decision, or any legal effect.
