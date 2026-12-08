# 02 — PDF signing, visible appearance and multiple signers

Status: **specified; implementation unverified**. Source checklist: [02](../checklists/02-pdf-appearance.md). Shared policy: [system contract](00-system-contract.md); verification: [01](01-pdf-verification.md).

## Outcome and boundaries

Create an incremental PDF signature using the selected certificate and token-held private key, invisibly by default or with a visible signature appearance. A visible image by itself is not a signature. Preserve existing signed bytes and reject operations that violate a certification or field-lock policy; do not silently make an earlier signature invalid. The current Python CLI's one invisible live-token test is a reference, not evidence that this Rust implementation works.

## Skill, eye and execute interfaces

| Type | Proposed interface | Contract |
| --- | --- | --- |
| Skill | `pfa-sign help pdf-sign` and `skills/pdf-sign/SKILL.md` | Explain exact page coordinates, overlay limitations, certificate identity, required authorization, visible vs invisible, errors and recovery. |
| Eye | `pfa-sign pdf-sign preview INPUT --output OUTPUT --certificate FINGERPRINT [--page N --rect X,Y,W,H] [--preview-out IMG] [--plan-out PLAN] [--json]` | Offline by default. Inspect input and existing signatures, hash source, disclose certificate and output, render only when requested. A generated image is labelled `PREVIEW — NOT SIGNED`. |
| Execute | `pfa-sign pdf-sign execute --plan PLAN [--json]` | Require an authorized ready plan; revalidate exact bytes, token/cert, placement, output and document permissions; sign once and publish a new output without overwriting. |
| MCP | `pdf_sign_preview` / `pdf_sign_execute` | Same application operations and schemas; the client supplies the preview plan to execute. Host authorization remains separate from the plan hash. |

Commands are proposed. A PDF page number is **1-based**; `page=1` means first page. Rectangle uses PDF user-space units (1/72 inch before `/UserUnit` scaling), origin at the lower-left of the unrotated crop box: `[x,y,width,height]`; all are finite numbers, width and height strictly positive, and the rectangle must be wholly within the crop box. Preview shows both raw coordinates and visual placement after inherited page rotation. `/UserUnit`, crop-box offsets and `/Rotate` require explicit transformation; reject page geometry the chosen renderer/signer cannot reconcile. `--page/--rect` are required for visible mode; reject them for invisible mode unless an explicit documented policy supports it.

The plan binds `input_sha256`, file size, output identity, `certificate_sha256`, field name, mode, page, rectangle, signer label, reason, location, profile, trust/network policy, expiry and operation version. Do not copy a personal certificate subject into the plan by default. The certificate signer identity is the certificate subject; display text is user-provided appearance metadata, never a claim that the certificate identity changed. Default field name is `SignetSignature-N`, where N is the lowest positive integer whose full field name is unused; preview binds the chosen name, and execute rejects the plan if it is no longer available.

## Appearance and preview

The visual appearance contains a signer label, a clear "Digitally signed" description and optionally reason/location. The displayed clock is **claimed local time**, not a trusted timestamp, unless a separately validated TSA token exists. Text must support Romanian diacritics using a redistributable embedded font; ensure legibility, no clipping and no untrusted script execution. Preview may open an existing local viewer or render a local PNG only at the user-specified path. The textual equivalent includes page, rectangle, text and limitations. The application must not upload the input to obtain a preview.

All-pages parity is deliberately separate from a single signature: a single signature covers a signed revision, not one page. Whether DigiSigner draws repeated appearances or applies multiple signatures is a **fixture gate**. Until verified, expose only one appearance per signature; do not market a repeated visual mark as multiple cryptographic signatures.

## Rust boundaries and flow

`signet-core::pdf_sign` owns `PdfSignRequest`, `PdfSignPlan`, placement validation and authorization requirements. `signet-crypto::pdf_sign` creates the incremental revision and CMS; `signet-platform::pkcs11` performs the exact token signature; `signet-platform::renderer` renders locally. `signet-cli` and MCP translate requests to the same core service. Candidate [underskrift](https://github.com/kushaldas/underskrift) documents external signing and visible signatures, but `/ByteRange`, CMS signed-attribute encoding, hashing-vs-prehash behavior, SafeNet mechanism support and incremental-revision compatibility must be experimentally verified before selecting it.

1. Parse a bounded snapshot; enumerate all signature fields and revisions. Run read-only policy analysis; refuse encrypted/unsupported PDFs or indeterminate certification permissions for an operation that might change protected content.
2. Resolve a unique public certificate, validate its required key usage and select the token through [08](08-certificates.md). Existing PIN storage is accessed only at execution, not preview.
3. Generate an unsigned plan and optional appearance preview; report signed-byte hash, output collision, expected local/network effects and unknowns. No token signing or persistent output unless an explicit preview artifact is requested.
4. On execute, validate plan freshness and independently supplied authorization; re-read/hash exact bytes, recheck page geometry, output, token/cert and field policy. Use immutable in-memory or safely locked snapshot as signer input.
5. Prepare a detached PDF signature with enough reserved `/Contents`, construct CMS signed attributes exactly once, invoke PKCS#11 once using the documented supported mechanism, assemble and validate the output before publishing. If reserved space is insufficient after a token operation, return `unknown`/failure with an operation receipt; do not silently sign again.
6. Publish through a tested no-overwrite strategy and report input/output hashes, certificate fingerprint, field and verification result. A file appearing on disk is not proof of certificate trust or recipient acceptance.

## Testable acceptance

| ID | Case | Required result |
| --- | --- | --- |
| P01 | Invisible disposable PDF | One cryptographic signature, whole signed revision covered; local reader/independent verifier report integrity. |
| P02 | Visible page 1, all four rotations, crop offsets and Romanian diacritics | Local preview and final appearance match within documented rendering tolerance; reported coordinates match actual field. |
| P03 | Invalid page, negative/NaN/out-of-bounds rectangle, missing font | Preview is blocked with reason; no PIN read, token call or output. |
| P04 | Existing signature and permitted second signature | Original PDF bytes remain prefix of output; each signature validates with independently reported later revisions. |
| P05 | DocMDP/field lock or unsupported encrypted input | Refuse before token use; no silent invalidation or overwrite. |
| P06 | Changed input, plan, certificate, geometry or destination after preview | Reject stale plan before signing; no output. |
| P07 | User cancels, token removed, output created concurrently, process interrupted after token use | No overwrite; distinguish `failed` from `unknown`; no automatic retry. |
| P08 | No `--preview-out`/`--plan-out` | Preview leaves no persistent artifact, performs no login/signature/network call. |
| P09 | Disposable live-token signature | Compare rendered output and signature integrity with a separate signature-aware reader; report revocation uncertainty from 01. |

Unit tests cover geometry and plan binding; integration tests use synthetic signer and PDF fixtures; real eToken, independent PDF renderer and independent verifier are separate acceptance evidence. Adversarial review must cover modified byte ranges, signed-attribute mechanism mismatches and incremental-update attacks. No code change is merge-ready until an adversarial review is applied.

## Failure, rollback and unresolved facts

Token authentication errors are not retried automatically. A crash or token timeout after a signature request may have produced a signature: mark `unknown`, preserve a redacted receipt and require reconciliation. A failed operation may delete only its own temporary files; never delete existing PDFs or credentials. Roll back by switching the tested installation back to the previous version, not by altering signed documents.

Provider-specific capability, exact signing mechanism, PDF reader validation, installed font licensing and all-pages appearance remain explicit evidence gates. User authorization is required before signing anything other than an expressly authorized disposable test. Sources: [DigiSigner manual](https://digisign.ro/uploads/Manual-de-utilizare-DigiSigner-One-Q2-2015.pdf), [pyHanko PDF signing](https://docs.pyhanko.eu/en/stable/cli-guide/signing.html), [underskrift external signing](https://github.com/kushaldas/underskrift).
