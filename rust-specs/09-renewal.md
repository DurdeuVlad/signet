# 09 — DigiSign certificate renewal and user handoff

Status: **specified; provider integration and renewal eligibility unverified**. Checklist [09](../checklists/09-renewal.md); shared [contract](00-system-contract.md), token/certificates [08](08-certificates.md).

## Objective and boundary

Show the selected certificate's expiry and the verified current renewal prerequisites, then guide the user through supported DigiSign steps. A local status or handoff must not imply that a renewal has been requested, paid, approved, issued or installed. DigiSign's documented process can require identity documents, a contract, payment and a provider-side application. No supported renewal API has been established; the default executable outcome is `handoff_required`, not a fabricated automated renewal.

## Skill, eye and execute

| Type | Proposed interface | Behavior |
| --- | --- | --- |
| Skill | `pfa-sign help renewal`; `skills/renewal/SKILL.md` | Explain where to verify current provider instructions, clock/expiry interpretation, potential identity/payment/contract steps and certificate rotation. |
| Eye | `pfa-sign renewal preview --certificate FP [--plan-out PLAN] [--json]` | Offline by default: show certificate expiry and captured UTC time, provider requirements from a locally versioned source with retrieval date, known/unknown eligibility, possible user actions and stale-information indicator. Explicit network lookup is separate and discloses endpoints. |
| Execute | `pfa-sign renewal execute --plan PLAN [--json]` | Open or present the official provider URL only when requested, or perform a separately documented authorized local step. Return `handoff_required` until a verifiable provider response exists. |
| MCP | `renewal_preview`, `renewal_handoff` | Return the same facts. Do not expose identity-document upload, payment, contract acceptance or credential submission as autonomous tools. |

The preview identifies the certificate by public SHA-256 fingerprint, expiration UTC, observed local/system time and provider documentation version; it does not display full personal certificate data by default. Display `eligibility=unknown` when current provider rules, entitlement or identity data are unavailable. A cached provider statement must carry its retrieval date; a past rule or displayed price must not be presented as current without verification. The plan binds certificate fingerprint, selected local action/provider URL, network policy and expiry; it contains no PIN, identity scan or payment data.

## Rust boundaries and sequence

`signet-core::renewal` owns the state model and user-facing explanations; `signet-platform::provider_info` optionally retrieves documented public provider information; `signet-platform::browser_handoff` opens an official URL at the user's request; certificate discovery remains owned by [08](08-certificates.md). Do not reverse engineer a private provider API or simulate a provider success.

1. Read selected public certificate metadata without token login where possible. Capture one UTC instant and calculate expiry duration; do not infer provider renewal eligibility solely from days remaining.
2. Present source URL and freshness. A network-free preview reads no provider endpoint; when an explicit online check is requested, disclose URL and do not send certificate details or scans without specific authorization.
3. Generate a plan only for the selected local action or provider handoff. Validate the fingerprint, URL allowlist, expiry and authorization at execution; open no unexpected redirect or unrelated site.
4. Report `not_started|handoff_required|user_action_required|provider_status_unknown|completed_verified`. The last status requires authoritative evidence and is not set by merely opening a browser, making a payment or receiving a locally generated file.
5. After a user-authorized renewal, rediscover public certs; compare old/new fingerprints, key usages and validity. Do not assume the key ID or token selector remains unchanged; require an unambiguous user selection. Never delete or overwrite old token objects automatically.

## Acceptance matrix

| ID | Case | Required result |
| --- | --- | --- |
| R01 | Test certificates before, within and beyond a configured policy window | Accurate UTC expiry calculation; provider eligibility marked unknown unless rule is current and sourced. |
| R02 | Offline or stale provider source | Zero network calls; show source date and `eligibility=unknown` where freshness cannot be established. |
| R03 | Preview with no `--plan-out` | No persistent files, browser opening, token login, payment or upload. |
| R04 | Plan altered, expired, different certificate or non-provider URL | Reject before browser/provider action. |
| R05 | Provider page opened successfully | `handoff_required`, not `completed_verified`. |
| R06 | Synthetic replacement certificate with changed token/key ID | Detect and display public differences; never silently replace the signing identity or delete old certificate. |
| R07 | Real renewal | Remains untested until separately authorized; document provider receipts and user-controlled actions without storing identity scans in test fixtures. |

## Failures and rollback

No retries that submit duplicate orders, charge money or overwrite a token. The user must control identity verification, payment and agreements. Rollback removes local guidance code only; it cannot reverse provider issuance or a payment. Confirm provider API, terms, documentation freshness and exact certificate-selection behavior before making implementation claims. Source: [DigiSign online renewal instructions](https://digisign.ro/uploads/Instructiuni-reinnoire-online.pdf).
