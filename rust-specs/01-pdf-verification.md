# 01 — PDF signature verification and revocation

Status: **specified; implementation and interoperability unverified**. Source checklist: [01](../checklists/01-pdf-verification.md). Shared rules: [system contract](00-system-contract.md). A plan is not evidence that a crate, token or authority behaves as specified.

## Objective and limits

For every digital signature in a PDF, report separately: parsed signature field, cryptographic integrity and covered byte ranges, later revisions and modification-policy result, signer identity and certificate path, evaluation time, revocation status for the required certificates, and timestamp status. A single overall conclusion must not suppress a failed or unknown dimension. This slice is read-only: it neither signs nor modifies the PDF or token, and does not upload documents. It is not a legal determination that a signature is qualified or that ONRC will accept it.

First supported target: local Windows x86-64, a bounded-size PDF input, and detached CMS/PAdES PDF signatures supported by the selected verifier. Unsupported `/SubFilter`, encryption, compression, cryptographic algorithm or PDF structure yields a typed `unsupported`/`indeterminate` result; do not silently skip a signature and then say the document is valid. Other PDF profiles and platform support are feature gates, not assumptions.

## Inputs and operations

| Surface | Proposed interface | Input and output |
| --- | --- | --- |
| Skill | `pfa-sign help pdf-verification`; local `skills/pdf-verification/SKILL.md` | Explain field meanings, offline/online effects, examples, statuses and recovery. No claims of completed validation from inspection. |
| Eye | `pfa-sign verify inspect INPUT.pdf [--json]` | Read a local snapshot; output file SHA-256, byte length, PDF parse support, page count if available, signature-field names and whether each is filled, declared subfilter and available signing-time metadata. No certificate-chain or revocation conclusion; no network, token login or mutation. |
| Execute | `pfa-sign verify run INPUT.pdf [--offline | --online] [--json]` | Read one immutable byte snapshot; verify every filled signature under the named `signet-pdf-current-v1` policy; return per-signature results and aggregate. `--offline` is default. `--online` is an explicit network-read opt-in, not permission to upload the document. |
| MCP | `pdf_verify_inspect` and `pdf_verify_run` | Same input/result semantics via the slice-11 stdio adapter; MCP does not add policy. Only add these tools after the CLI contract exists. |

For online mode, the preview lists responder locations discovered in public certificate extensions as **untrusted URLs**, whether HTTP/HTTPS, and exactly which verification requests may be sent. It sends nothing itself. Online execution may send certificate serial/issuer-derived OCSP information and request CRLs; it never sends the PDF, PIN or private key. Refuse non-HTTP(S) URLs, redirects to loopback/private/link-local/metadata destinations by default, oversized responses and redirect loops; resolve and enforce address policy on every redirect and connection. Preserve an explicit provider-configuration escape hatch only after security review; no silent bypass. Offline mode uses locally supplied evidence and makes zero network calls.

## Data contracts

The common result envelope is defined in [00](00-system-contract.md). `data` contains:

```json
{
  "input_sha256":"<64 lowercase hex characters>",
  "policy":"signet-pdf-current-v1",
  "network_mode":"offline",
  "evaluation_time":"2026-01-01T10:00:00Z",
  "document_status":"indeterminate",
  "signatures":[{
    "field":"Signature1",
    "subfilter":"ETSI.CAdES.detached",
    "integrity":"valid",
    "signed_revision_coverage":"complete",
    "later_modifications":"none",
    "certificate_path":"trusted",
    "revocation":"unknown",
    "timestamp":"not_present",
    "conclusion":"indeterminate",
    "reasons":["REVOCATION_EVIDENCE_UNAVAILABLE"]
  }]
}
```

The JSON is illustrative, not an actual validation receipt. Contract values: integrity `valid|invalid|unsupported|unknown`; signed revision coverage `complete|partial|invalid|unknown`; later modifications `none|permitted|forbidden|unknown`; certificate path `trusted|untrusted|invalid|unknown`; revocation `good|revoked|unknown|not_checked`; timestamp `valid|invalid|unknown|not_present|not_checked`; conclusion `valid|invalid|indeterminate`. `inspect` returns no `conclusion` field. Field names and redacted public-certificate fingerprints are available; personal certificate subject details require an explicit verbose flag and must not enter default logs.

Default evaluation time is one captured UTC instant per request. A claimed local signing time is untrusted metadata and must not move certificate evaluation to the past. A cryptographically validated, trusted timestamp may support a historical policy only when the adapter implements and tests that policy; otherwise display its existence/status and evaluate the documented current-time policy. Embedded OCSP/CRL/TSA material is not automatically trusted: validate signer/issuer relationship, scope, validity interval, signature and policy before use.

## Deterministic verdict

1. Reject malformed or overlapping byte ranges, out-of-bounds intervals, a `/Contents` gap that does not match the signature, inconsistent revisions and cryptographically invalid CMS as `invalid`; unsupported or ambiguous parsing yields `indeterminate`, not valid.
2. Verify digest and CMS over the exact signed byte ranges; independently classify modifications after the signed revision. If the engine cannot prove that a later revision complies with the applicable policy, return `unknown` and make the conclusion `indeterminate`.
3. Build paths using configured trust anchors, not arbitrary embedded intermediates. Distinguish invalid path, no trusted anchor and inability to build/validate. A self-signed or intermediate certificate becomes an anchor only through an explicitly configured trust policy, never automatically.
4. Require valid non-revocation evidence for each certificate for which policy requires it; a verified revoked status yields `invalid`, absent/expired/unavailable/unauthorized evidence yields `unknown` and conclusion `indeterminate`. Do not label an unchecked certificate `good`.
5. A signature is `valid` only when integrity, coverage, permitted modifications, applicable trust, required revocation and any required timestamp checks pass. An optional timestamp that is present but invalid is reported invalid and prevents the default policy from giving a full-valid conclusion. No signatures: document status `unsigned`; at least one invalid signature: document `invalid`; otherwise any indeterminate signature: document `indeterminate`; all valid: document `valid`. `unsigned` is not an alias for valid.

Use the common exit contract: valid `0`; malformed invocation/input `2`; unsigned or invalid signature `3`; indeterminate `4`; operational failure `6`. Explain unsigned separately in JSON and text. The exact mapping is frozen only after CLI consistency tests across slices.

## Rust boundaries and candidate evaluation

`signet-core::verify` owns `VerifyRequest`, `VerificationPolicy`, `SignatureReport`, aggregation and typed status/reason codes. `signet-crypto::pdf_verify` implements a `PdfVerifier` port and maps its library's error and validation model; `signet-platform::http` enforces URL/network bounds; `signet-cli` and MCP are adapters. No vendor object appears in JSON or the core public API. The candidate [underskrift `SignatureVerifier`](https://docs.rs/underskrift/latest/underskrift/verify/struct.SignatureVerifier.html) documents per-signature verification, offline/online configuration and a policy interface. Its built-in basic policy lists signature, digest, byte range and chain checks; **do not assume it enforces Signet's required revocation or modification semantics**. Test its source, algorithms, Windows behavior and adversarial corpus before adoption; if it cannot prove the required behavior, return unsupported and evaluate another maintained implementation. `pyHanko` and Adobe Reader are independent reference validators for fixtures, not proof by themselves.

## Execution sequence

1. Freeze JSON schema and a state table with stable reason codes. Produce local synthetic trust anchors, test signer certs and PDF fixtures; do not use the user's personal certificate as a shared test fixture.
2. Add bounded input reading and PDF signature enumeration with explicit unsupported results and limits against decompression, allocation, recursion and network exhaustion. Set concrete limits in configuration, expose them in help, and test that exceeding a limit fails closed.
3. Add offline crypto, coverage and revision analysis; then chain building and authenticated evidence validation. Keep trust sources and network policy injectable so fixture tests are deterministic.
4. Add opt-in network resolution with redirect/address checks and strict request/response size/time limits. Capture the existing real DigiSign OCSP/CRL failure without changing the user’s trust store; classify the cause only when the cryptographic and issuer evidence supports it.
5. Implement human and JSON views from the same semantic report. Add MCP mapping only with slice 11. Validate output against an independent reader and record its actual trust settings and conclusions.

## Acceptance matrix

| ID | Fixture / action | Required observation |
| --- | --- | --- |
| V01 | Unmodified signed PDF, trusted chain, authenticated good revocation evidence | One filled signature, valid integrity/coverage/path/revocation and `valid`; exit 0. |
| V02 | Change a byte inside signed ranges | Integrity invalid, document invalid, exit 3; no token or network required. |
| V03 | Overlapping/out-of-file byte ranges or `/Contents` mismatch | Invalid structure or unsupported parsing; never full-valid. |
| V04 | Append allowed and forbidden incremental revisions | Distinguish permitted/forbidden; unresolved change analysis gives indeterminate, never silently accepted. |
| V05 | Expired, revoked and untrusted signer fixtures | Distinct path/revocation causes; verified revocation is invalid; unknown is not good. |
| V06 | OCSP signer unauthorized, invalid CRL scope, stale response, offline/no evidence | No accepted revocation evidence; indeterminate under default policy; exact reason and exit 4. |
| V07 | Multiple signatures, one valid and one invalid/unsupported | Preserve each report; invalid dominates; unsupported cannot vanish from aggregate. |
| V08 | Unsigned or malformed PDF, encrypted/unknown subfilter | Unsigned is not valid; malformed is typed error; unsupported is explicitly indeterminate. |
| V09 | Local HTTP test server redirects to loopback/private address; slow/oversized response | Network protection rejects it. A dedicated isolated test harness may explicitly permit its test endpoint; production default remains deny. |
| V10 | Inspect/run offline with a mock network provider recording calls | Zero network calls, zero token login, PDF bytes unchanged, no persistent output. |
| V11 | Existing disposable real-token PDF, online and offline | Record exact status, reason and trust configuration without copying personal data to source control; reproduce or narrow the observed DigiSign revocation failure. |
| V12 | Acrobat/other signature-aware reader plus pyHanko on same disposable signed/tampered files | Capture each reader's configuration and result; explain disagreement rather than using disabled revocation to manufacture a pass. |

## Failure, rollback and open evidence

`inspect` and `run` must not write user documents; rollback removes only newly installed verifier code and keeps trust stores, credentials and input files intact. Network unavailability is not proof of revocation or proof of good status. No actual provider response, existing personal token certificate or original ONRC document is to be published in fixtures.

Implementation cannot truthfully claim full DigiSign/ONRC interoperability until the revocation failure, required trust anchors and recipient policy are independently established. Exact library version and vetted algorithm/policy limits remain **verification gates**, not user choices to guess. A live test uses only an already-created disposable PDF and must not modify the token.

Primary sources: [DigiSign manual](https://digisign.ro/uploads/Manual-de-utilizare-DigiSigner-One-Q2-2015.pdf), [underskrift verifier API](https://docs.rs/underskrift/latest/underskrift/verify/struct.SignatureVerifier.html), [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280), [RFC 6960](https://www.rfc-editor.org/rfc/rfc6960), [Adobe validation steps](https://helpx.adobe.com/acrobat/desktop/e-sign-documents/manage-digital-signatures/validate-digital-sign.html).
