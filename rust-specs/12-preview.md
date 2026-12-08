# 12 — Local document preview and review

Status: **specified; renderer and exact visual fidelity unverified**. Checklist [12](../checklists/12-preview.md); shared [contract](00-system-contract.md), [PDF signing](02-pdf-appearance.md), [CLI/audit](10-cli-audit.md).

## Objective

Let a person or agent inspect the exact PDF bytes that would be used by a later operation. Show page content, geometry, appearance placement and an accessible textual description when applicable. This subsystem creates no signature, does not decrypt, and does not determine certificate validity. A renderer preview is an estimate; document rendering may differ between PDF viewers.

## Interfaces

| Type | Proposed interface | Behavior |
| --- | --- | --- |
| Skill | `pfa-sign help preview`; `skills/preview/SKILL.md` | Explain exact input binding, rendering fidelity, local output, accessible text and limitations. |
| Eye | `pfa-sign document preview INPUT --page N [--rect X,Y,W,H] [--preview-out IMAGE] [--plan-out PLAN] [--json]` | Offline bounded read, selected-page render, source SHA-256, page geometry and explicitly marked non-final overlay. No token, signing, upload or persistent file unless an output path is supplied. |
| Execute | Downstream `pdf-sign execute --plan PLAN` or another explicit operation | Preview itself is read-only. Downstream execute binds to the same bytes and user authorization; if the requested operation only inspects or verifies, no state change is invented. |
| MCP | `document_preview` and the selected downstream execute tool | Return structured metadata and, when supported, a bounded local preview artifact; never upload document or screenshot to a third party automatically. |

Page numbering and PDF-user-space coordinate conventions are defined by [02](02-pdf-appearance.md). Preview output includes page number, page count, unrotated crop box, `/Rotate`, `/UserUnit`, image dimensions and scale, optional rectangle, source hash, `preview_not_signed=true`, warnings and explicitly requested artifact path. A textual equivalent must communicate placement, including when a user cannot access a visual image. Overlay a visible warning without altering the source.

## Rust boundaries and data flow

`signet-core::preview` owns snapshot identity, metadata and plan binding; `signet-platform::pdf_renderer` wraps a local renderer behind a narrow, bounded API; `signet-cli`/MCP display the same report. Candidate renderer selection requires Windows compatibility, license and reproducible-build review. PDF content, embedded JavaScript, URLs, external resources and actions are untrusted; rendering must not execute them or access network. If the selected renderer cannot enforce that boundary, block the preview for that document rather than claiming isolation.

1. Open a file within explicitly authorized scope, obtain an immutable bounded snapshot, compute SHA-256 and parse metadata with resource limits. Detect path/reparse changes and reject unresolvable ambiguity.
2. Render requested page locally into an in-memory buffer; if placement is requested, transform the unrotated crop-box rectangle to visual coordinates and label it an estimate. Reject out-of-page coordinates, invalid rotation, oversized resolution and unsupported encryption.
3. Return a human-readable report and JSON with matching facts. Write an image or plan only if a caller explicitly specifies a non-existing local output. Do not persist snapshots or thumbnails by default; remove only identified temporary resources.
4. The later signing operation must consume the exact immutable bytes or reread and compare SHA-256 and file identity, then recheck geometry and all plan parameters. Hash equality detects ordinary drift, not a malicious same-user process or proof of authorization.

## Acceptance matrix

| ID | Fixture / action | Required observation |
| --- | --- | --- |
| PVR01 | First, last, rotated and cropped pages with Romanian text | Metadata matches local reference renderer; preview marks exact target and is legible. |
| PVR02 | Visible overlay then actual disposable signature | Measured bounds match within documented pixel/point tolerance; final signature independently validates. |
| PVR03 | No artifact destinations | No persistent files, network request, token login or signing call. |
| PVR04 | Source, rectangle or cert changes after preview | Downstream execute rejects stale plan before signing. |
| PVR05 | Malformed/encrypted/huge PDF or renderer timeout | Bounded failure; no partial persistent artifact, no external action execution. |
| PVR06 | Text-only / accessible client | Page, placement, warnings and plan status conveyed without needing the image. |
| PVR07 | Explicit image destination already exists | No overwrite; fail before publishing preview. |

## Rollback and unresolved evidence

Renderer choice, exact sandbox guarantees, acceptable image dimensions and matching tolerances require implementation evidence; do not claim perfect rendering parity. Removing the preview module must not delete user-created artifacts or affect signing. Do not upload documents or launch a third-party remote viewer without explicit permission. Sources: [pyHanko PDF signing](https://docs.pyhanko.eu/en/stable/cli-guide/signing.html), [DigiSigner manual](https://digisign.ro/uploads/Manual-de-utilizare-DigiSigner-One-Q2-2015.pdf).
