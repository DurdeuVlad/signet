//! Preview image rendering: the document is rasterized with a visible
//! warning overlay — injected at the PDF level into an in-memory copy, so
//! the source bytes are never altered and no pixel manipulation or font
//! files are needed. The overlay is an opaque banner across the top of the
//! page carrying the preview warning in a base-14 font, plus a stroke
//! rectangle marking the exact placement target when one is requested.

#![cfg(windows)]

use lopdf::{Document, Object, Stream, dictionary};

use crate::pdf_parse::parse_bytes;
use crate::pdf_render::{RenderError, RenderedPage, render_page_png};

#[derive(Debug)]
pub enum PreviewImageError {
    /// The input cannot be parsed or is outside the supported subset.
    InputUnsupported,
    /// The requested page does not exist.
    InvalidPage,
    /// The platform renderer failed or is unavailable.
    RendererFailed,
}

impl From<RenderError> for PreviewImageError {
    fn from(error: RenderError) -> Self {
        match error {
            RenderError::UnsupportedPage => Self::InvalidPage,
            RenderError::UnrenderableInput => Self::InputUnsupported,
            RenderError::RendererFailed => Self::RendererFailed,
            // Bounded-deadline failures surface as renderer failures at
            // the preview boundary: the preview contract distinguishes
            // input problems from renderer problems, and a timeout is
            // the renderer failing to produce, never an input verdict.
            RenderError::RendererTimeout | RenderError::RendererBusy => Self::RendererFailed,
        }
    }
}

/// The banner text is fixed ASCII: it is a warning, not user content, and
/// never carries document-derived data.
const BANNER_TEXT: &str = "PREVIEW ONLY - NOT SIGNED - NOT A DOCUMENT";
const BANNER_HEIGHT: f64 = 24.0;

/// Render `page` (1-based, matching the preview report convention) of the
/// validated document bytes to a PNG with the unsigned-preview banner and
/// the optional placement rectangle (in unrotated crop-box user units, as
/// `[x, y, width, height]` millionths) marked visibly.
pub fn render_preview_page(
    bytes: &[u8],
    page: u32,
    placement_units: Option<[f64; 4]>,
    max_dimension: u32,
) -> Result<RenderedPage, PreviewImageError> {
    let (_, mut document) = parse_bytes(bytes).map_err(|_| PreviewImageError::InputUnsupported)?;
    inject_overlay(&mut document, page, placement_units)?;
    let mut overlaid = Vec::new();
    document
        .save_to(&mut overlaid)
        .map_err(|_| PreviewImageError::InputUnsupported)?;
    Ok(render_page_png(&overlaid, page - 1, max_dimension)?)
}

/// Append the overlay content stream to the target page and ensure the
/// banner font resource exists. Everything happens on the in-memory copy.
fn inject_overlay(
    document: &mut Document,
    page: u32,
    placement_units: Option<[f64; 4]>,
) -> Result<(), PreviewImageError> {
    let pages = document.get_pages();
    let Some(&page_id) = pages.get(&page) else {
        return Err(PreviewImageError::InvalidPage);
    };
    let [x0, y0, x1, y1] = page_crop_box(document, page_id)?;
    let width = x1 - x0;
    let font_id = ensure_banner_font(document);
    // Opaque banner across the top edge in unrotated user space: yellow
    // fill, dark red frame, dark red warning text. Vector-only operators —
    // no transparency state, no font embedding, nothing executable.
    // Absolute coordinates: the banner hugs the crop box's real top edge
    // regardless of where the origin sits — a nonzero or negative-origin
    // page must never push the warning off-canvas.
    let top = y1 - BANNER_HEIGHT;
    let left = x0;
    // Fit the banner inside the page width: Helvetica-Bold capitals average
    // about 0.68 em, so the font size shrinks on narrow pages within a
    // legibility floor.
    let font_size = (width * 0.88 / (BANNER_TEXT.len() as f64 * 0.68)).clamp(6.0, 12.0);
    let text_width_estimate = BANNER_TEXT.len() as f64 * 0.68 * font_size;
    let text_x = left + ((width - text_width_estimate) / 2.0).max(2.0);
    let text_y = top + (BANNER_HEIGHT - font_size) / 2.0 + 2.0;
    let mut operators = format!(
        "q\n1 1 0.55 rg\n{left:.2} {top:.2} {width:.2} {BANNER_HEIGHT:.2} re f\n\
         0.55 0 0 RG 2 w\n{left:.2} {top:.2} {width:.2} {BANNER_HEIGHT:.2} re S\n\
         BT /OVLYF {font_size:.1} Tf 0.55 0 0 rg {text_x:.2} {text_y:.2} Td ({BANNER_TEXT}) Tj ET\n",
    );
    if let Some([x, y, rect_width, rect_height]) = placement_units {
        // The contract coordinate space is crop-box lower-left — translate
        // into absolute user space by the crop origin.
        let (x, y) = (x + x0, y + y0);
        operators.push_str(&format!(
            "0 0.35 1 RG 2.5 w\n{x:.2} {y:.2} {rect_width:.2} {rect_height:.2} re S\n"
        ));
    }
    operators.push_str("Q\n");
    // Resolve the page's EFFECTIVE resources — own or inherited through the
    // parent chain — before borrowing mutably. A page relying on inheritance
    // must receive a clone of the inherited dictionary: setting a fresh
    // minimal one would strip the original content stream's fonts and
    // corrupt the very rendering the preview exists to show.
    let existing_resources = {
        let mut effective = None;
        let mut current = page_id;
        for _ in 0..64 {
            let Ok(dictionary) = document.get_dictionary(current) else {
                break;
            };
            if let Ok(object) = dictionary.get(b"Resources") {
                effective = Some(match object.clone() {
                    Object::Dictionary(existing) => existing,
                    Object::Reference(reference) => document
                        .get_dictionary(reference)
                        .ok()
                        .cloned()
                        .unwrap_or_else(|| dictionary! {}),
                    _ => dictionary! {},
                });
                break;
            }
            let Ok(parent) = dictionary.get(b"Parent") else {
                break;
            };
            let Ok(reference) = parent.as_reference() else {
                break;
            };
            current = reference;
        }
        effective.unwrap_or_else(|| dictionary! {})
    };
    // The font dictionary must also be fully resolved before the mutable
    // borrow: an indirect `/Font 5 0 R` is routine in real generators, and
    // treating it as absent would discard every original font.
    let existing_fonts = match existing_resources.get(b"Font").ok().cloned() {
        Some(Object::Dictionary(existing)) => existing,
        Some(Object::Reference(reference)) => document
            .get_dictionary(reference)
            .ok()
            .cloned()
            .unwrap_or_else(|| dictionary! {}),
        _ => dictionary! {},
    };
    let stream = Stream::new(dictionary! {}, operators.into_bytes());
    let stream_id = document.add_object(Object::Stream(stream));
    let page_dictionary = document
        .get_dictionary_mut(page_id)
        .map_err(|_| PreviewImageError::InputUnsupported)?;
    // Append to the existing content chain without disturbing it.
    let contents = page_dictionary
        .get(b"Contents")
        .ok()
        .cloned()
        .unwrap_or(Object::Null);
    let chained = match contents {
        Object::Reference(existing) => Object::Array(vec![
            Object::Reference(existing),
            Object::Reference(stream_id),
        ]),
        Object::Array(mut entries) => {
            entries.push(Object::Reference(stream_id));
            Object::Array(entries)
        }
        _ => Object::Reference(stream_id),
    };
    page_dictionary.set("Contents", chained);
    // Merge the overlay font into a page-local copy of the effective
    // resources: every key the original content streams need keeps
    // resolving exactly as before, and /OVLYF joins them.
    let mut resources = existing_resources;
    let mut fonts = existing_fonts;
    fonts.set("OVLYF", Object::Reference(font_id));
    resources.set("Font", Object::Dictionary(fonts));
    page_dictionary.set("Resources", Object::Dictionary(resources));
    Ok(())
}

/// Add the banner font object once and return its reference.
fn ensure_banner_font(document: &mut Document) -> (u32, u16) {
    document.add_object(Object::Dictionary(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica-Bold",
    }))
}

/// The page crop box in absolute user units — the overlay coordinate frame.
/// Rotation is intentionally not applied: the banner rotates with the page
/// content, which keeps it parallel to what it marks. MediaBox/CropBox are
/// inheritable page attributes and resolve through the parent chain exactly
/// like the metadata path — without this, routine real-world shapes (the
/// box living on the /Pages root) diverge between metadata and rendering.
fn page_crop_box(document: &Document, page_id: (u32, u16)) -> Result<[f64; 4], PreviewImageError> {
    let inherited = |key: &[u8]| -> Option<Object> {
        let mut current = page_id;
        for _ in 0..64 {
            let dictionary = document.get_dictionary(current).ok()?;
            if let Ok(object) = dictionary.get(key) {
                return Some(match object.clone() {
                    Object::Reference(reference) => document.get_object(reference).ok()?.clone(),
                    other => other,
                });
            }
            let parent = dictionary.get(b"Parent").ok()?.as_reference().ok()?;
            current = parent;
        }
        None
    };
    let media = inherited(b"MediaBox")
        .or_else(|| inherited(b"CropBox"))
        .ok_or(PreviewImageError::InputUnsupported)?;
    let values = media
        .as_array()
        .map_err(|_| PreviewImageError::InputUnsupported)?
        .clone();
    if values.len() != 4 {
        return Err(PreviewImageError::InputUnsupported);
    }
    let number = |object: &Object| -> Option<f64> {
        match object {
            Object::Integer(value) => Some(*value as f64),
            Object::Real(value) => Some((*value).into()),
            _ => None,
        }
    };
    let numbers: Vec<f64> = values.iter().filter_map(number).collect();
    if numbers.len() != 4
        || !numbers.iter().all(|value| value.is_finite())
        || numbers[2] - numbers[0] <= 0.0
        || numbers[3] - numbers[1] <= 0.0
    {
        return Err(PreviewImageError::InputUnsupported);
    }
    Ok([numbers[0], numbers[1], numbers[2], numbers[3]])
}

/// Outcome of an explicitly requested preview-image publication.
#[derive(Debug)]
pub enum PublishPreviewOutcome {
    /// The image artifact was created exactly once at the destination.
    Created,
}

#[derive(Debug)]
pub enum PublishPreviewError {
    /// Input unreadable, malformed, encrypted or outside the subset.
    InputUnsupported,
    /// The requested page does not exist.
    InvalidPage,
    /// The platform renderer failed.
    RendererFailed,
    /// The destination exists or cannot be published atomically — no
    /// overwrite ever happens (PVR07).
    DestinationUnavailable,
}

/// Render the page with overlay and publish the PNG to `destination` —
/// never overwriting. The input bytes are read once through the boundary
/// and are exactly the bytes rasterized; the destination must not exist.
pub fn publish_preview_png(
    input_bytes: &[u8],
    page: u32,
    placement_units: Option<[f64; 4]>,
    max_dimension: u32,
    destination: &std::path::Path,
) -> Result<PublishPreviewOutcome, PublishPreviewError> {
    let rendered = render_preview_page(input_bytes, page, placement_units, max_dimension).map_err(
        |error| match error {
            PreviewImageError::InputUnsupported => PublishPreviewError::InputUnsupported,
            PreviewImageError::InvalidPage => PublishPreviewError::InvalidPage,
            PreviewImageError::RendererFailed => PublishPreviewError::RendererFailed,
        },
    )?;
    crate::publish::publish_new_file(destination, &rendered.png)
        .map_err(|_| PublishPreviewError::DestinationUnavailable)?;
    Ok(PublishPreviewOutcome::Created)
}
