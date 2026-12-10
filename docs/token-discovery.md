# Token and certificate discovery

Status: implemented only for explicit synthetic fixture input. Live PKCS#11 module loading, SafeNet interoperability, real X.509 parsing, token login, credential access, selection for signing and MCP token tools are not implemented.

## Command

```text
signet token list --fixture PATH [--json]
signet token list [--json]
```

With `--fixture`, the command reads one bounded JSON file through the Windows local-file boundary and reports the public token/certificate inventory described by that fixture. It performs no login, network access, credential-store access, persistent write or live token access. Without `--fixture`, the command exits 6 with `live-token-discovery-unsupported`; Signet does not simulate hardware discovery.

The fixture adapter exists so discovery and ambiguity semantics can be tested without a real token, PIN, personal certificate or private key. It is not evidence that a SafeNet token exposes the same objects without login.

## Result data

A successful `token-list` data object is:

```json
{
  "discovery_state": "unique|multiple",
  "login_used": false,
  "tokens": [
    {
      "selector": "lowercase-sha256-hex",
      "label": "display text",
      "manufacturer": "display text",
      "model": "display text",
      "certificate_state": "public|login-required",
      "certificates": [
        {
          "fingerprint": "lowercase-sha256-hex",
          "certificate_type": "machine text",
          "issuer": "display text",
          "not_before": "display text",
          "not_after": "display text",
          "key_usage": ["machine text"],
          "extended_usage": ["machine text"],
          "key_capability": "present|absent|unknown"
        }
      ]
    }
  ]
}
```

Human output emits the same object as one compact JSON value in `discovery=...`, preventing dynamic metadata from injecting additional output lines. JSON mode places the same object in `data`.

`discovery_state` is `unique` for one token and `multiple` for several distinct labels. An empty fixture returns `token-not-found` with exit 5. Duplicate token labels return `token-ambiguous` with exit 5; Signet never chooses the first duplicate silently. Distinct multiple tokens remain an inventory, not a selection for signing.

The token selector is the SHA-256 of the canonical JSON array `[label, manufacturer, model, serial]`. The serial is used only inside this digest and is never output. The selector is stable for identical public attributes, but it is an opaque correlation identifier, not proof of possession, authorization or token trust. If two tokens have duplicate labels, discovery fails before selection even when their selectors differ.

`certificate_state=login-required` means the fixture represents a token whose certificate objects are not publicly readable without login. Certificate metadata is then unknown and the certificate array is empty; Signet does not attempt login. `key_capability` only compares the certificate's token-scoped `key_id` with visible key-object IDs: exactly one match is `present`, no match is `absent`, and a missing or duplicated ID is `unknown`. It does not prove that a private key is accessible, uncorrupted or usable for any signing mechanism.

## Fixture schema `1.0`

Fixtures must contain only synthetic public data. Unknown fields are rejected so private-key-shaped input cannot become part of the discovery contract. Maximum input size is 64 KiB; at most 16 tokens, 32 certificates per token, 64 key IDs per token and 16 usage values per usage list are accepted. Certificate hex input is limited to 16,384 lowercase hexadecimal characters.

```json
{
  "schema_version": "1.0",
  "tokens": [
    {
      "label": "Synthetic Token",
      "manufacturer": "Synthetic Manufacturer",
      "model": "Synthetic Model",
      "serial": "synthetic-serial",
      "certificate_access": "public",
      "certificates": [
        {
          "type": "x509",
          "der_hex": "3003020101",
          "issuer": "Synthetic Issuer",
          "not_before": "2026-01-01T00:00:00Z",
          "not_after": "2027-01-01T00:00:00Z",
          "key_usage": ["digital-signature"],
          "extended_usage": ["client-authentication"],
          "key_id": "synthetic-key-id"
        }
      ],
      "key_ids": ["synthetic-key-id"]
    }
  ]
}
```

`serial`, `certificates` and `key_ids` may be omitted; omitted serial/key lists default to empty. `key_id` may be null or omitted. When `certificate_access` is `login-required`, `certificates` and `key_ids` must be empty because the fixture represents what is visible before login.

The `der_hex` value is synthetic byte content used to calculate the certificate fingerprint. The current implementation does not parse it as X.509 and does not validate that issuer, validity or usage values came from those bytes. A future live adapter must perform real parsing and interoperability tests before making stronger claims.

## Safety boundaries

Output intentionally omits token serials, certificate `key_id` values, key-object IDs, DER bytes, certificate subjects, object/session handles, PINs, credential data and private-key attributes. Unknown fixture fields, including private-key-shaped fields, invalidate the fixture. Display strings are bounded and control/bidirectional-control characters are replaced with `[redacted]`; malformed machine values become `output-field-redacted`. Input paths are not echoed.

Warnings are `fixture-backed-discovery-not-live-token`, `certificate-metadata-not-trust-evidence` and `key-capability-not-signing-proof`. Certificate visibility is not certificate trust, chain validation, revocation status, key correctness, consent or signing authority.

Fixture errors use `token-fixture-invalid` for malformed JSON, wrong schema/version, excess size/counts, invalid hex and inconsistent login-required content. Boundary errors retain their existing reason mapping. A fixture read failure uses `input-read-failed`.
