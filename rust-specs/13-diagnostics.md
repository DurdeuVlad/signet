# 13 — Configuration, health checks and diagnostics

Status: **specified; implementation and network/provider checks unverified**. Checklist [13](../checklists/13-diagnostics.md); shared [contract](00-system-contract.md), [token](08-certificates.md), [verification](01-pdf-verification.md), [audit](10-cli-audit.md).

## Objective and limits

Explain why a configured local operation is ready, blocked or indeterminate without automatically changing the user's PC, credentials, trust stores or token. Diagnostic checks are observations, not proof that future signing will succeed. Local checks are offline by default; online revocation/TSA probes require explicit selection and disclose destinations and data. A preview of diagnostics does not itself run those probes.

## Interfaces

| Type | Proposed interface | Behavior |
| --- | --- | --- |
| Skill | `pfa-sign help doctor`; `skills/doctor/SKILL.md` | Explain checks, output codes, privacy, network effects, remedies and when user/provider action is needed. |
| Eye | `pfa-sign doctor preview [--offline] [--checks LIST] [--json]` | List exact local checks, optional network targets, potential disclosed data, known permissions and expected outputs; no probes, token login, signing or persistent artifact. |
| Execute | `pfa-sign doctor run [--offline|--online] [--checks LIST] [--json]` | Execute selected read-only checks and return independent results. `--online` is an explicit opt-in to disclosed network reads, not consent to upload documents. |
| MCP | `doctor_preview`, `doctor_run` | Same bounded diagnostic service and policy; no automatic fix tool. |

Local checks: configured PKCS#11 module existence/architecture and signature status when available; token visibility without login; public certificate selection and validity dates; clock/timezone; current configured trust source; configured output directory existence/writability using a non-persistent, operation-owned test only if explicitly requested. Do not equate public certificate visibility with successful private-key signing. Online checks: selected OCSP/CRL/TSA endpoint availability and authenticated response validation where supported. Health checks must not send a document, PIN, private key or full personal certificate subject to a third party.

## Rust ownership and behavior

`signet-core::diagnostics` owns check IDs, semantic outcomes and what a result means. `signet-platform::windows_diagnostics` observes Windows/module/token details through existing token interfaces; `signet-platform::network` enforces URL/address/redirect restrictions and bounded timeouts. `signet-core::config` owns validated configuration, never secrets. CLI and MCP adapt shared types; no network or Windows calls hidden in a renderer.

1. Parse configuration and select an explicit finite list of checks. Reject unknown names and invalid values before any check. Expose configured timeouts, file limits, trust policy and selected certificate fingerprint; redact private identity by default.
2. Preview returns `checks[]` with `id`, `kind=local|network`, description, data sent, target and possible side effects, plus `ready|blocked|indeterminate`. Offline is a guaranteed no-network mode. A proposed writeability test is disclosed and omitted unless specifically requested.
3. Execute captures one UTC evaluation time and runs only selected checks. Each result includes `status=pass|fail|unknown|not_checked`, reason code, elapsed time and actionable next step. For path access, distinguish missing, permission-denied and unsupported without printing secrets. For clock, show observed time and reference source; no remote clock inference without an explicit request.
4. Network checks validate response provenance and actual certificate/evidence status; successful TCP or HTTP 200 is only connectivity, not trust or good revocation. Block unsafe certificate-supplied URLs, redirect loops, excessive bytes and timeouts using the shared network adapter. Report `unknown` when evidence cannot be validated.
5. Return identical semantics in text and JSON. Optionally write a redacted report only to an explicit non-existing destination; sharing/uploading it requires separate explicit authorization. Never silently remove or install certificates, change proxy settings or reset a PIN.

## Configuration contract

Use a versioned per-user local configuration path, selected explicitly or from a documented Windows user-profile default; network and writes are disabled unless an operation requests them. Store module path, public certificate fingerprint, timeout, allowed trust-source identifier, output defaults and optional proxy/TSA references; never store the PIN or a proxy password in configuration. Validate unknown security-critical fields as errors. A future configuration write uses skill/preview/execute, a plan-bound diff and user-approved local destination; read-only `doctor` does not mutate configuration.

## Acceptance matrix

| ID | Case | Required result |
| --- | --- | --- |
| D01 | Offline preview and run with network instrumentation | Zero network calls; preview runs no checks or writes; run reports only selected local observations. |
| D02 | Missing DLL, wrong architecture, absent token, ambiguous cert | Distinct per-check errors; other safe checks may continue. |
| D03 | Expired cert, invalid clock and unreadable trust store | Individual statuses and causes; no automatic repair. |
| D04 | Endpoint timeout, unauthorized responder, malicious redirect, oversized response | `unknown`/failed network result; no false `good` or access to disallowed internal targets. |
| D05 | Fake PIN, credential and personal-data markers in errors | No secret or unnecessary identifiers in text, JSON or report. |
| D06 | Explicit report destination exists or report write fails | No overwrite; report publication failure separately from check results. |
| D07 | Actual SafeNet local-only diagnostic | Record public module/token/certificate visibility; never retrieve or validate PIN just for health status. |

## Recovery and gates

Stop a check on unavailable authorization, excessive resources or unsafe URL. User-facing instructions may point to DigiSign support but must not send a message automatically. Rollback removes local diagnostic code only and does not change Windows settings, certificates, logs or credentials. Proxy authentication methods and actual DigiSign endpoint semantics must be verified before claims of parity. Sources: [DigiSigner settings manual](https://digisign.ro/uploads/Manual-de-utilizare-DigiSigner-One-Q2-2015.pdf), [RFC 6960 OCSP](https://www.rfc-editor.org/rfc/rfc6960).
