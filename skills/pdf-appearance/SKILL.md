---
name: pdf-appearance
description: Place and render a visible PDF signature appearance in signet — embedded-font text composition, placement validation, page rendering verification, and the strict boundary that a visual stamp is never cryptographic proof. Use when positioning visible signatures, composing appearance text, or verifying what a signed page will look like.
---

# Visible PDF signature appearance — what exists and how it works

The appearance machinery is four modules with a strict pipeline.
A visible appearance is a human-facing rendering aid ONLY — it is never
cryptographic integrity, never trust, never legal authority. The
cryptographic signature lives in the CMS layer; the appearance is paint.

## The pipeline and its real operations

1. **Placement validation** — `pdf_appearance::validate` checks a
   `Placement` rectangle against the page's real media box. Out-of-page
   or degenerate rectangles reject before anything is composed.
2. **Text composition** — `pdf_appearance::compose` builds
   `AppearanceText` lines for the stamp. Content is exact: what you
   compose is what renders. No template magic, no hidden fields.
3. **Font embedding** — `pdf_font` machinery embeds the font subset
   into the document so the appearance renders identically on viewers
   without the font. `EmbeddedFont` carries exactly the glyphs used —
   no system-font dependency at view time.
4. **Rendering verification** — `pdf_render::render_page_png` rasterizes
   the composed page so the result can be inspected as an image BEFORE
   any signing. What you verify is the `RenderedPage` pixel output, not
   a hope.
5. **Revision preparation** — `pdf_signvisible::prepare_visible_revision`
   with an `AppearanceSpec` assembles the incremental revision carrying
   the appearance for the later cryptographic signing step. The
   appearance revision and the signature are prepared together so the
   visual and cryptographic layers cannot drift apart.

## Boundaries that never relax

- The appearance is never evidence of signature validity. Verify
  signatures through the verification path, never by looking at paint.
- Composition reads no identity or certificate private data — text
  lines are exactly what the caller supplies.
- Rendering is bounded: renderer failures and resource use are bounded
  surfaces, never unbounded rasterization of hostile input.
- Out-of-page placement rejects before compose — never clipped silently.

## What does not exist yet

Live-token signing interoperability with independent readers is
hardware-gated evidence that cannot be fabricated — do not claim
reader acceptance beyond what the interoperability evidence lanes
actually demonstrate. Consult the acceptance evidence tests for the
exact proven envelope.
