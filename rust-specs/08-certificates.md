# 08 — Token discovery, certificate selection and PIN lifecycle

Status: **specified; Rust/SafeNet and credential compatibility unverified**. Checklist [08](../checklists/08-certificates.md); shared [contract](00-system-contract.md), verification [01](01-pdf-verification.md).

## Objective and security boundary

Discover SafeNet PKCS#11 modules, slots, tokens, public certificates and key capabilities; select the exact intended certificate/key without hardcoded personal identifiers; authenticate locally and use the key without exporting it. Windows Credential Manager protects saved credentials in the user's account context; it does not isolate a secret from a malicious process or agent running as that same user. Preserving unattended operation means accepting that limitation, not claiming a cryptographic approval boundary.

The legacy Python implementation uses a user-scoped generic credential through python-keyring, service `PFA-DigiSign-eToken`, username `token-pin`. Its backend first looks up the service target, then a compound username/service target. Existing Windows credential contents must never be dumped to inspect representation. Rust compatibility with that backend's target, encoding and persistence is **unproven** and must first be tested using a throwaway credential with a randomly named target. User's saved PIN is neither read nor overwritten during design/research. Rust `logout` ends the Signet session without deleting its stored credential and does not guarantee SafeNet single-logon caches were cleared.

## Skill, eye and execute

| Type | Proposed interface | Behavior |
| --- | --- | --- |
| Skill | `pfa-sign help certificates`; `skills/certificates/SKILL.md` | Explain discovery, selection, PIN entry, saved-credential risk, token lockout, logout and rotation. |
| Eye | `pfa-sign token list [--json]`; `pfa-sign cert inspect [--json]`; `pfa-sign cert export-preview --fingerprint FP --output PATH --plan-out PLAN` | Public metadata only when token permits unauthenticated access; show inaccessible fields as unknown. Export preview does not write the certificate; an explicitly requested plan file is the only persistent artifact. |
| Execute | `pfa-sign cert export --plan PLAN`; `pfa-sign auth`; `pfa-sign status`; `pfa-sign logout` | Export public certificate only after revalidating plan and destination. `auth` uses private local input. `status` reports presence without revealing PIN. `logout` ends the Signet session; explicit local PIN removal separately targets a token and role and preserves its links and token record. |
| MCP | `token_inspect`, `certificate_inspect`, `certificate_export_preview`, `certificate_export_execute` | Never expose `auth` PIN input, credential retrieval, token initialization, PIN change, token deletion or arbitrary private-key operations to MCP. |

Discovery returns redacted token manufacturer/model and a stable opaque token selector constructed from public token attributes; no token serial in logs by default. A certificate selector is its SHA-256 DER fingerprint. `cert inspect` reports certificate type, fingerprint, subject only under explicit verbose mode, issuer, `not_before`, `not_after`, key usage, extended usage and whether corresponding key capability is `present|absent|unknown`. Selection requires exactly one token/certificate satisfying caller's explicit criteria; duplicate labels or fingerprints on multiple tokens are ambiguous until caller chooses a token selector.

## PKCS#11 module, sessions and mechanism

`signet-core::token` owns semantic selectors, capability/selection rules and the `TokenProvider` port. `signet-platform::pkcs11` owns `cryptoki` initialization, dynamic loading, sessions and `CKR_*` translation. `signet-platform::credential` owns Windows generic credentials and local PIN input. `signet-crypto` requests a `Signer` operation; CLI/MCP cannot request raw secret export. Candidate [cryptoki](https://docs.rs/cryptoki/latest/cryptoki/context/struct.Pkcs11.html) exposes read-only sessions and a session-sign API; actual SafeNet initialization, token behavior and mechanisms require a real test.

1. On Windows x86-64, discover a configured absolute SafeNet module path. The current module path is system-specific; do not hardcode a personal token label or certificate ID. Show module signature/path and allow a configured alternative only under a documented trust policy. Fail if architecture or DLL loading is incompatible; do not download or install drivers automatically.
2. Initialize the module once per process using supported locking; enumerate `get_slots_with_token`, then token/public certificate objects. PKCS#11 slot IDs, sessions and object handles are process-lifetime values, never persisted across restarts. Serialize login/signing operations per token and do not share a session concurrently. On `CKR_DEVICE_REMOVED`/invalid handle, close the session and report token changed; no automatic sign retry.
3. Use DER SHA-256 of certificate as public identity. Associate a certificate and private key using matching `CKA_ID` plus token identity and suitable mechanism/key attributes; verify with a disposable signature/public-key check in the specifically authorized live test. `CKA_ID` is token-scoped and may change after renewal. If absent or ambiguous, fail instead of guessing.
4. For a requested signature, choose the exact allowed `CKM_*` mechanism only after querying token capability and proving the library expects raw message, DigestInfo or prehash as appropriate. Prevent double hashing. `CKA_ALWAYS_AUTHENTICATE`, protected authentication path and SafeNet cache may require extra token prompts; if unsupported, surface a typed error and user action.

## PIN lifecycle and migration

For identity-linked operation, the [identity subsystem](15-identity.md) supersedes this section's proposed Rust credential storage: one optional encrypted vault PIN record per token and authentication role is shared by explicitly linked profiles. Identity/token/certificate selection, local approval, lifecycle and migration follow that specification; the existing Python credential is untouched absent separately authorized, tested migration. The CLI `auth` interface below is a human-operated entry point to the same vault-backed credential lifecycle, not a second PIN store. Its secure entry can use the dedicated local UI instead of a terminal. No identity profile or link authorizes signing by itself.

`auth` rejects non-interactive input and accepts no PIN flags, environment variables, files, MCP parameters or stdin pipes. Read the PIN without echo; do not print length or value. If a credential is already present, use the explicit private replacement workflow. Attempt exactly one token login. Save to the identity vault only after success, and return a redacted status. Credential writes and token login can succeed independently; if storage fails, report failure and do not claim persisted auth.

For `CKR_PIN_INCORRECT` or `CKR_PIN_LOCKED` on a stored PIN, stop without retry and preserve the saved credential. Tell the user it may be stale and offer the explicit private replacement or removal workflow; deleting the credential requires authorization. Other PKCS#11 failures do not imply an incorrect PIN and must not delete it. `status` is `saved|absent|unavailable`; it does not prove token login, credential freshness or future signing. Rust secret buffers should use a reviewed zeroization strategy, but the spec does not promise complete erasure from libraries, Windows memory, paging or dumps. This deliberately changes the legacy Python CLI's automatic-deletion behavior; migration must document and test the difference.

Migration sequence: use synthetic Credential Manager entries to verify UTF encoding and python-keyring compound-target behavior; prove that Rust can read/delete its own entries; compare intended compatibility with the Python service only with explicit user approval for a real credential transition. Do not copy secrets into a new target or remove the old one speculatively. If compatibility is not proven, Rust reports `AUTH_MIGRATION_REQUIRED` with instructions to run local auth rather than reading a stale fallback.

## Result/error contract

Semantic errors: `MODULE_NOT_FOUND`, `MODULE_UNTRUSTED`, `TOKEN_NOT_FOUND`, `TOKEN_AMBIGUOUS`, `CERTIFICATE_NOT_FOUND`, `CERTIFICATE_AMBIGUOUS`, `KEY_ASSOCIATION_UNKNOWN`, `MECHANISM_UNSUPPORTED`, `AUTH_REQUIRED`, `PIN_INCORRECT`, `PIN_LOCKED`, `CREDENTIAL_STORE_UNAVAILABLE`, `TOKEN_REMOVED`, `TOKEN_RESULT_UNKNOWN`. Never include the PIN, full exception payload containing secrets, private-key attributes or raw session handles in logs or JSON. Use `not_checked`/`unknown` for private capabilities unavailable without login; do not imply the key has been successfully tested merely because a public certificate is visible.

## Acceptance matrix

| ID | Scenario | Required result |
| --- | --- | --- |
| K01 | No token, one token, two tokens with same label | Missing/unique/ambiguous results; never choose first silently. |
| K02 | Same certificate in two tokens, missing or duplicate `CKA_ID` | Bind token selector plus fingerprint or reject; do not persist object handles. |
| K03 | Non-interactive `auth`, empty input, wrong PIN | Reject pipe/empty; one login attempt maximum; no credential stored or printed. |
| K04 | Synthetic Windows credential create/read/delete and python-keyring compatibility | Verify target, persistence, encoding and compound fallback with throwaway entries only. |
| K05 | Saved PIN rejected; explicit user-operated credential removal fails | No automatic retry or deletion. If authorized removal fails, report that the credential may remain; status and exit reflect failure. Logout does not remove a PIN. |
| K06 | Token removed after login, concurrent session access, restart | Release handles and serialize operations; unknown completion is not retried. |
| K07 | Public certificate export with changed token, path collision or changed plan | Reject before write; private key cannot be exported through interface. |
| K08 | Specifically authorized disposable live-token signing test | Verify the association and exact mechanism against public certificate; record only non-sensitive fingerprints and validator results. |

## Gates and rollback

The exact SafeNet module location, supported mechanisms, thread behavior, `CKA_ALWAYS_AUTHENTICATE`, credential-blob encoding and user's encryption-key availability require observed evidence. No token initialization, PIN reset, content deletion, certificate renewal or driver install is part of discovery. Roll back by returning to the existing Python launcher while leaving user credential and token untouched. Sources: [cryptoki session](https://docs.rs/cryptoki/latest/cryptoki/session/struct.Session.html), [Microsoft Credential Manager](https://learn.microsoft.com/en-us/windows/win32/secauthn/credential-management), [DigiSign token guidance](https://digisign.ro/instalarea-certificatului-digital/).
