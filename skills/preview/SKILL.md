---
name: preview
description: Preview PDF page geometry and render unsigned preview images with the signet CLI — crop-box coordinate truth, overlay semantics and no-overwrite discipline. Use when inspecting page geometry, producing preview renders, or interpreting preview output.
---

# Document preview with signet

`document preview` reports bounded page geometry and, when explicitly asked,
renders the page locally into a **new** image file carrying a visible
unsigned-preview overlay. A preview is never a signature, never authorization,
never a trust or validity statement. The render is rasterized through the
Windows in-box PDF rasterizer — no network, no token, no third-party renderer.

## Command

```
signet document preview [--json] PATH --page N [--rect X,Y,W,H] [--preview-out IMAGE]
```

- `--page` is 1-based. Beyond the page count: exit 2, `invalid`,
  `invalid-preview-page`.
- `--rect X,Y,W,H` evaluates a candidate placement rectangle in the page's
  coordinate space without committing to anything.
- `--preview-out IMAGE` renders the page with the overlay into exactly that
  new path. **If the file exists the operation refuses**: exit 3, `blocked`,
  `destination-exists` — previews never overwrite. Note the error message
  itself is redacted (`Output field redacted.`): machine output never echoes
  raw destination paths in failure text.

## Reading the result

Key data fields, all verified in this build:

| field | meaning |
| --- | --- |
| `sha256` | exact input bytes hashed |
| `crop_box_millionths` | crop box in millionths of a PDF unit — `[0,0,300000000,300000000]` for a 300×300 page |
| `coordinate_space` | `unrotated-crop-box-lower-left-x-right-y-up` — placement math is crop-relative, origin lower-left |
| `rotate_degrees_clockwise` | declared page rotation; coordinates stay unrotated |
| `rendering` | `not-performed` or `rasterized-with-unsigned-overlay` |
| `plan_status` | `not-created` — preview never authors plans |
| `preview_not_signed` | always true — the overlay marks output as unsigned |

## Verified examples (synthetic one-page PDF, this build)

```
> signet document preview --json doc.pdf --page 1
exit 0 — rendering "not-performed", geometry exact, no file written

> signet document preview --json doc.pdf --page 1 --preview-out preview.png
exit 0 — rendering "rasterized-with-unsigned-overlay";
preview.png created once (14466 bytes for the 300×300 blank fixture)

> signet document preview --json doc.pdf --page 99
exit 2 — "status":"invalid","error":{"code":"invalid-preview-page",…}

> signet document preview --json doc.pdf --page 1 --preview-out preview.png   (again)
exit 3 — "status":"blocked","error":{"code":"destination-exists",…}
```

## What the overlay guarantees — and what it does not

The rendered image carries a visible banner marking it as an unsigned
preview, so a screenshot of the artifact cannot be mistaken for a signed
document. The overlay is a human-facing marking only: it says nothing about
the source document's correctness, and a determined editor could crop an
image. The integrity anchor is the input SHA-256 in the result, not the
pixels.

## Effect boundaries

Reads only the input document; writes only the explicitly requested new
preview path; no network, no token, no credential access. Rendering is local
rasterization — the document is never uploaded anywhere.
