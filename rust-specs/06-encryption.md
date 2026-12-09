# 06 — Certificate-based file encryption and decryption

Status: **specified; DigiSigner-compatible envelope unsupported pending exact wire-format evidence; user token encryption key unknown**. Evidence: [encryption envelope evidence](../docs/encryption-envelope-evidence.md). Checklist [06](../checklists/06-encryption.md); shared [contract](00-system-contract.md), trust [01](01-pdf-verification.md), token discovery [08](08-certificates.md).

## Objective and scope

Encrypt local file bytes for one or more explicitly selected recipient certificates and decrypt an interoperable envelope using an appropriate private key without exporting that key. The current qualified signing certificate does not by itself establish the existence or suitability of an encryption certificate/key. Encryption does not create a digital signature or establish the sender's identity. Confidentiality and integrity/authenticity are reported separately.

The implementation must determine the actual DigiSigner ONE envelope encoding, recipient identifiers, supported algorithms, padding and token-key mechanism from disposable fixtures. Until then, `digisign-compatible` is an unsupported profile, not a guessed format. Prefer a modern authenticated encryption profile when supported by both sides; do not silently downgrade if interoperability requires legacy unauthenticated CBC or weak algorithms. Any exception requires an explicit documented policy and user decision.

## Skill, eye and execute

| Type | Proposed interface | Behavior |
| --- | --- | --- |
| Skill | `pfa-sign help crypto`; `skills/crypto/SKILL.md` | Explain recipient certificates, required key usages, profile integrity limits, output handling and recovery. |
| Eye | `pfa-sign crypto preview INPUT --operation encrypt|decrypt [--recipient CERT] [--output OUTPUT] [--plan-out PLAN] [--json]` | Encrypt: show plaintext hash/length, public recipient fingerprints, validity/key-usage and algorithm proposal. Decrypt: inspect envelope metadata, recipient IDs, algorithms and key availability without decrypting. Offline by default. |
| Execute | `pfa-sign crypto execute --plan PLAN [--json]` | Recheck authorized exact bytes, output, recipient fingerprints/key usage and algorithm policy; encrypt or decrypt once. Write only to the non-existing planned output. |
| MCP | `crypto_preview`, `crypto_execute` | Same contracts; do not expose secret-key or PIN retrieval. |

The plan binds `operation`, input SHA-256, output, ordered and deduplicated recipient certificate fingerprints, chosen envelope/algorithm/padding, key identifier for decryption, policy version, allowed network and expiry. `preview` must never obtain or expose plaintext by decrypting an envelope. Cert revocation/trust are reported under shared policy; do not call a recipient trusted based solely on a supplied certificate. Plans and receipts exclude plaintext, private keys, PINs and certificate personal identifiers by default.

## Rust boundaries and flow

`signet-core::encryption` owns recipient and integrity policy; `signet-crypto::cms_envelope` wraps a reviewed CMS/encryption implementation; `signet-platform::pkcs11` performs key unwrap/decryption only if the token key supports the mechanism; `signet-platform::atomic_output` handles publication. Native libraries must be isolated behind safe Rust interfaces. [OpenSSL CMS](https://docs.openssl.org/master/man1/openssl-cms/) documents multi-recipient CMS, but Windows PKCS#11 provider/key support and DigiSigner wire compatibility are evidence gates.

1. Parse bounded inputs and public certificates/envelope using a maintained implementation. Validate required encryption key usage, certificate validity and profile; show unknown revocation independently. Reject duplicate recipient identities or incompatible parameters.
2. Plan the operation. For encrypt, generate fresh cryptographically secure randomness and content-encryption key only during execute, not preview; wrap that key independently for each selected recipient. For decrypt, locate exactly one matching token key and supported mechanism; do not assume the signing key can decrypt.
3. Execute revalidates input hash, certificate/key fingerprints, policy, output and authorization. Handle external-provider errors as semantic errors; never print plaintext, PIN, unwrapped key or certificate personal details in logs.
4. For authenticated encryption, verify the authentication tag before publishing any plaintext. For an explicitly supported unauthenticated legacy envelope, report `integrity=not_provided` and never claim tamper detection. Do not output partial plaintext after authentication failure.
5. Write to an operation-owned temporary file with restrictive user-level permissions where supported and publish with tested no-overwrite semantics; remove only identified temporaries on failure. `fsync`/crash behavior and cloud/network filesystem limitations must be documented. Hashes of low-entropy confidential files can leak information; do not publish them externally or retain them in logs by default.

## Result and error contract

`data` includes `operation`, `envelope_format`, `cipher`, `recipient_fingerprints`, `confidentiality`, `integrity`, `input_sha256`, `output_sha256` on success and `output_path`; no content or private key. `integrity` is `verified|failed|not_provided|unknown`. Distinguish `RECIPIENT_INVALID`, `RECIPIENT_KEY_USAGE_UNSUPPORTED`, `KEY_NOT_FOUND`, `TOKEN_REMOVED`, `ENVELOPE_UNSUPPORTED`, `AUTHENTICATION_FAILED`, `POLICY_DISALLOWS_ALGORITHM`, `OUTPUT_COLLISION` and `UNKNOWN_OUTCOME`.

## Acceptance matrix

| ID | Fixture / action | Required observation |
| --- | --- | --- |
| E01 | Encrypt binary data to two synthetic recipients | Each matching private key decrypts exactly; unrelated key fails. |
| E02 | Authenticated envelope with altered ciphertext/tag | No plaintext is published and integrity reports failure. |
| E03 | DigiSigner-supported unauthenticated legacy profile | Only when explicitly enabled and tested; report `not_provided`, never claim tamper detection. |
| E04 | Wrong/expired certificate, missing key usage, duplicate recipients | Clear preview error or indeterminate trust; no encryption or token call. |
| E05 | Decrypt preview | Reads metadata only; zero token private-key operation and no plaintext output. |
| E06 | Changed input/recipient/plan, output race, disk-full or interruption | No overwrite or partial published plaintext; truthful error/unknown receipt. |
| E07 | Disposable DigiSigner and independent OpenSSL fixtures both directions | Record actual formats, algorithms and verification outcome; a successful software-key test is not a token test. |
| E08 | Specifically authorized disposable live encryption-token test | Demonstrate decryption with the correct token key without exporting it; record non-sensitive evidence. |

## Stop, risk and rollback

Stop on absent encryption key, unsupported token mechanism, non-interoperable profile or unclear recipient identity; do not try an alternate key automatically. Rollback removes the feature, not user data, certificates or token objects. Never put real plaintext, live token identifiers or private certificates into shared fixtures. Sources: [RFC 5652](https://www.rfc-editor.org/rfc/rfc5652), [OpenSSL CMS](https://docs.openssl.org/master/man1/openssl-cms/), [DigiSign encryption certificates](https://www-dr.digisign.ro/produse-servicii/certificate-criptare/).
