# 03 — Trusted timestamps and long-term validation

Status: **specified; provider and interoperability evidence pending**. Checklist: [03](../checklists/03-timestamps.md). Inherits [system contract](00-system-contract.md), [PDF verification](01-pdf-verification.md) and [PDF signing](02-pdf-appearance.md).

## Objective and profile boundaries

Allow a caller to request a cryptographically verifiable RFC 3161 timestamp when creating a PDF/CMS signature, and later request evidence packaging and archival maintenance where the selected profile and implementation support it. Distinguish: the signer's claimed local time; an unverified timestamp; a valid TSA signature/imprint; TSA certificate trust and revocation; historical evidence at the signing time; and later archival maintenance. Do not equate any single one of these with a qualified timestamp or automatic legal acceptance.

Target profile names: `basic` (signature without required TSA), `pades-b-t` (signature timestamp), `pades-b-lt` (B-T plus required validation information), `pades-b-lta` (B-LT plus archival document timestamp and future maintenance). These names are offered only after a standards/profile conformance suite validates the exact output; until then return `unsupported_profile` rather than labeling an approximate result. This spec does not assert DigiSign ONE itself implements every level.

## Three interfaces

| Type | Proposed interface and behavior |
| --- | --- |
| Skill | `pfa-sign help timestamp` plus `skills/timestamp/SKILL.md`; define profile, network disclosure, credentials, validity and renewal limits. |
| Eye | `pfa-sign timestamp preview INPUT --profile PROFILE [--output OUTPUT] [--plan-out PLAN] [--json]`; show input hash, TSA endpoint/identity, requested profile, evidence requirements, network destinations, known entitlement, unknowns and costs only if verified. Offline, no TSA or token call. Without an output, return a non-executable preview; require an output to create a ready executable plan. Persist a plan only with `--plan-out`. |
| Execute | `pfa-sign timestamp execute --plan PLAN [--json]`; execute only an authorized, current plan. A required unavailable TSA/evidence is an explicit failure, never an untimestamped success. |
| MCP | `timestamp_preview` / `timestamp_execute` delegate to the same service; plan and authorization rules are identical to the CLI. |

TSA configuration contains endpoint URL, trust-anchor set reference, optional credential **reference** (never the credential), allowed network policy, request timeout and response size limit. CLI arguments, plans, receipts and logs never contain a TSA password, user PIN or token private key. The preview labels entitlement, pricing, timestamp qualification and final validation as `unknown` until verified. A timestamp request contains a digest and related RFC 3161 metadata, not the document itself; disclose that digest and network destination before an online request.

## Rust ownership and algorithm

`signet-core::timestamp` owns `TimestampProfile`, `TsaPolicy`, `TimestampOutcome` and state transitions. `signet-crypto::timestamp` owns DER request/response, CMS/TSTInfo verification and PDF/CMS embedding behind a vetted library. `signet-platform::network` enforces HTTPS/TLS, destination policy, timeouts and size limits. CLI/MCP receive semantic results only. The underskrift documentation describes timestamp support, but its actual authentication options, certificate path validation, profile conformance, Windows and SafeNet behavior remain a release gate. Avoid implementing ASN.1, CMS or trust validation from scratch.

1. Preview reads an immutable source snapshot, selected signature/profile and configured TSA metadata; generate a versioned plan with hash, signer/TSA fingerprint or trust-policy reference, allowed destination, output identity and expiry. No TSA request, signing, secret access or persistent output unless an explicit plan path is requested.
2. Execute checks authorization, input hash, certificate and policy, output collision and plan expiry. Determine whether the operation creates a new signature or appends evidence to an existing one; reject unsupported or ambiguous transformations before token use.
3. Use a fresh cryptographically random nonce, derive the message imprint from the exact profile-defined bytes, and send an RFC 3161 request to the selected TSA. Bind the response to request version, status, hash algorithm, imprint and allowed policy; because the request includes a nonce, require the response nonce to be present and equal. Validate signed `TSTInfo`, TSA signature and `id-kp-timeStamping` certificate usage, path, evaluation time and revocation policy. Never trust a timestamp solely because the endpoint returned HTTP 200.
4. For B-LT, collect and verify applicable certificate/revocation evidence under a documented validation policy and add it to the correct document security structure. B-LTA adds a document timestamp after evidence. TSA authentication or evidence fetch must not leak user PIN or entire source document; no redirect to private/loopback/metadata endpoints without explicit, reviewed policy.
5. Before publication, use the verification port to inspect output, preserve prior signatures and return timestamp/trust/evidence states. Publication uses no-overwrite semantics. If an external response or token signature might have occurred but outcome is not durable, return `unknown` with a receipt and do not automatically retry.

## Result and error contract

The common envelope includes `profile_requested`, `profile_verified`, `tsa_fingerprint`, `timestamp_time_utc`, `imprint_match`, `nonce_match`, `tsa_chain`, `tsa_revocation`, `evidence_status`, `document_signature_status`, and redacted reason codes. Values `valid|invalid|unknown|not_checked|not_applicable` are used where meaningful; `profile_verified` must remain `unknown` if no independent profile conformance test was performed. Distinguish `TSA_UNAVAILABLE`, `TSA_REJECTED`, `TSA_RESPONSE_MISMATCH`, `TSA_UNTRUSTED`, `TSA_REVOCATION_UNKNOWN`, `EVIDENCE_UNAVAILABLE`, `PROFILE_UNSUPPORTED` and `OUTPUT_COLLISION` without printing secrets. A receipt records the input/output SHA-256, plan digest, operation status and public fingerprints, not request payloads or certificate personal data.

## Acceptance matrix

| ID | Action / fixture | Required outcome |
| --- | --- | --- |
| T01 | Offline preview with no output path | Zero token/TSA/network operations, no persistent output, accurate unknowns. |
| T02 | Local disposable TSA: valid nonce, imprint, signed response and test trust chain | Timestamp cryptographically valid; profile not claimed unless structural conformance independently checked. |
| T03 | Missing or wrong nonce, wrong imprint, altered TSTInfo, unauthorized TSA key usage or invalid signature | Reject; publish no output claiming timestamp success. |
| T04 | Unreachable/slow TSA, stale/revoked/unknown TSA cert, malformed or oversized response | Clear failed or indeterminate result; never downgrade to basic silently. |
| T05 | B-LT/B-LTA synthetic chain and authenticated OCSP/CRL fixtures | Independently confirm embedded evidence, preservation of earlier revisions, archival chain, and separate missing-evidence result. |
| T06 | Changed input/plan, changed TSA endpoint, output collision or expired plan | Reject before token/network side effects. |
| T07 | Retry/interrupt after token or TSA call | State is `unknown` if success is uncertain; no automatic repeat and no overwrite. |
| T08 | Specifically authorized disposable live-token/provider test | Independent validator and reader report signature, timestamp and trust states; record only non-sensitive evidence and service configuration. |

## Rollback, dependencies and unresolved evidence

Requires a verifier from [01](01-pdf-verification.md) and signing service from [02](02-pdf-appearance.md); [08](08-certificates.md) provides signer selection. Disabling or rolling back timestamp features does not alter existing signed files. No live purchase, provider credential enrollment or token renewal is authorized by this specification alone.

**Gates:** DigiSign TSA endpoint, authentication, user entitlement, service terms and qualified status are not known. Rust candidate compatibility and independent PAdES profile conformance are also unproven. Obtain evidence before declaring a profile supported; ask the user only for a provider-owned action or consequential choice that cannot be inferred. Sources: [RFC 3161](https://www.rfc-editor.org/rfc/rfc3161), [pyHanko timestamps and LTV](https://docs.pyhanko.eu/en/stable/cli-guide/signing.html), [DigiSign timestamp service](https://digisign.ro/produse-servicii/marcare-temporala/), [underskrift](https://github.com/kushaldas/underskrift).
