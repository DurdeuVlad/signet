---
name: certificates
description: Inspect synthetic token fixtures, select certificate-bearing tokens and manage the local identity catalog with the signet CLI — within the hard boundary that live token hardware is not implemented. Use when working with token discovery, certificate selection or identity setup, or interpreting their output.
---

# Certificates and tokens with signet

Token and certificate operations in this build are **fixture-backed only**: a
synthetic JSON fixture stands in for hardware discovery so the selection and
validation logic is exercisable end to end. Live PKCS#11 discovery, login and
signing are not implemented — commands needing them fail closed with explicit
reasons, never fabricated success. No PIN is ever accepted on a command line,
in a plan, or in output.

## Commands

```
signet token list [--fixture PATH] [--json]
signet token select [--fixture PATH] --certificate SHA256 [--token SELECTOR] [--json]
signet identity list [--json]
signet identity setup [--json]             — interactive hidden prompts only
```

- `token list` reads one explicit synthetic fixture and reports token metadata
  and public certificate descriptors. Without `--fixture` it attempts live
  discovery, which is unsupported: exit 6, `failed`,
  `live-token-discovery-unsupported`. `login_used` in output is always false —
  discovery never logs in.
- `token select` binds one certificate fingerprint to exactly one token
  selector. Unknown fingerprint: exit 3, `blocked`, `certificate-not-found`.
  A fingerprint matching zero or several tokens never resolves silently.
- `identity list` reads only the public catalog — display names, never
  secrets. Warning `catalog-hints-not-authorization` is always present:
  catalog entries are hints, never proof of consent or ownership.
- `identity setup` manages catalog names and encrypted vault fields through
  hidden interactive prompts. Non-interactive invocation fails closed: exit 6,
  `failed`, `private-console-unavailable` — there is no scriptable secret
  entry path, by design.

## Synthetic fixture format (test data only)

```json
{"schema_version": "1.0", "tokens": [{
  "label": "TokenA", "manufacturer": "M", "model": "M", "serial": "sn-1",
  "certificate_access": "public",
  "certificates": [{"type": "x509-signing", "der_hex": "3082010203040500",
    "issuer": "Synthetic CA", "not_before": "2026-01-01T00:00:00Z",
    "not_after": "2027-01-01T00:00:00Z",
    "key_usage": ["digital-signature"], "extended_usage": [], "key_id": "key-1"}],
  "key_ids": ["key-1"]}]}
```

Never put real certificates with personal data, real token serials or any
private key material in fixtures — synthetic bytes only. The `der_hex` above
is eight nonsense bytes, not a certificate.

## Verified examples (this build)

```
> signet token list --fixture tokens.json --json
exit 0
{"…","status":"success","data":{"discovery_state":"unique","login_used":false,
 "tokens":[{"selector":"ab3b0576…","label":"TokenA",…}]},"error":null}

> signet token select --fixture tokens.json --certificate d3d0814af16d4f97… --json
(the SHA-256 of the fixture's der_hex bytes)
exit 0 — selection_state "unique", token selector and fingerprint echoed

> signet token select --fixture tokens.json --certificate ffff… --json
exit 3 — "status":"blocked","error":{"code":"certificate-not-found",…}

> signet identity list --json
exit 0 — {"identities":[]} on a fresh catalog,
warnings ["catalog-hints-not-authorization"]

> signet identity setup --json        (no interactive console)
exit 6 — "status":"failed","error":{"code":"private-console-unavailable",…}
```

## Failure and recovery behavior

- `certificate-not-found` means the fingerprint matches nothing in the
  fixture — recompute the SHA-256 of the exact DER bytes; do not retry with
  truncated or reformatted hex.
- Selection ambiguity is a hard failure, not a first-match win: fix the
  fixture so one token owns the certificate.
- Anything reporting `login` or PIN use is a defect — no code path may log in
  during discovery or selection.

## Privacy and effect boundaries

Certificate descriptors are public metadata; the vault's private fields
(identity values, PIN entries) are encrypted at rest and never appear in any
list, select or error output. Token operations in this build perform no
network, no writes outside the explicit catalog/vault files in setup, and no
hardware contact. Authorization for signing is a separate, later act — a
successful selection is not consent.
