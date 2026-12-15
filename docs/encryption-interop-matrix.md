# Encryption interoperability matrix

Slice 06.06. Every cell records evidence or honest unknown — never
assumption. Generated from live test outcomes; regeneration procedure
at the bottom.

## Independent cross-tests — PROVEN LIVE

| Direction | Evidence | Status |
| --- | --- | --- |
| Windows CryptEncryptMessage → openssl cms -decrypt | tests/cms_envelope.rs `two_recipients_decrypt_exactly_through_openssl`: byte-exact recovery for BOTH recipients, unrelated key fails | PROVEN |
| openssl cms -encrypt → Windows CryptDecryptMessage | tests/cms_decrypt.rs `own_envelope_decrypts_byte_exact`: byte-exact platform recovery through memory-store synthetic key | PROVEN |
| Fresh key material per envelope | identical plaintext encrypts to different envelopes | PROVEN |
| Recipient validation | empty/malformed recipients reject exactly | PROVEN |

## Algorithm profile — documented exactly

- Key transport: RSA-OAEP capable (platform-selected per recipient key)
- Content encryption: AES-256-CBC
- **Integrity: NOT PROVIDED** — CBC is unauthenticated; malleability
  means silent corruption is possible. This is the legacy-interop
  profile; see slice 06.05 for the honesty contract. No tamper
  detection is claimed anywhere in the system.

## Vendor interoperability — HONESTLY UNKNOWN

| Question | Status |
| --- | --- |
| DigiSigner ONE envelope encoding | UNKNOWN — spec designates `digisign-compatible` as unsupported until wire format is determined from disposable fixtures; no fixture corpus exists in the project |
| Vendor recipient identifier forms | UNKNOWN — same gate |
| Vendor padding/mechanism requirements | UNKNOWN — same gate |

**Closure condition for the unknowns**: obtain disposable vendor
fixtures, analyze their actual recipient-info/algorithm structure, and
extend this matrix cell by cell. Until then any vendor-compat claim
would be fabrication.

## Regeneration

`cargo test --test cms_envelope --test cms_decrypt` — every PROVEN cell
above is executable evidence, rerun on demand. Skip conditions (absent
openssl, absent local synthetic keys) print explicit notices rather
than passing silently.
