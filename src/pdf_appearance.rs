//! Visible signature appearance construction (slice 02.04).
//!
//! The appearance is a form XObject containing text laid out inside the
//! annotation rectangle: the "Digitally signed by" line, optional reason
//! and location, and the claimed-local-time line honestly labelled as
//! claimed. Text uses the embedded Unicode font — Romanian diacritics
//! never degrade. Rotation needs no compensation: PDF viewers rotate
//! annotations together with page content, so an upright appearance in
//! annotation space is upright in the final view on rotated pages; what
//! rotation changes is the visual position reporting, handled by the
//! caller. Every validation failure fires before any token interaction —
//! page, rectangle and font are all checked here or upstream.

use crate::pdf_font::EmbeddedFont;
use std::fmt::Write as _;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AppearanceError {
    /// Non-finite, non-positive or otherwise invalid rectangle.
    InvalidRectangle,
    /// Text cannot be represented by the font (uncovered scalar).
    UncoverableText,
    /// Rectangle too small for legible text at the minimum size.
    TooSmall,
}

impl AppearanceError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::InvalidRectangle => "invalid-rectangle",
            Self::UncoverableText => "uncoverable-text",
            Self::TooSmall => "appearance-too-small",
        }
    }
}

/// A validated placement rectangle in unrotated crop-box user space.
/// Construction through `validate` only — invalid geometry cannot exist.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Placement {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

/// Validate a rectangle per the slice contract: all finite, width and
/// height strictly positive, wholly inside the crop box. `crop` is the
/// crop-box rectangle as (x0, y0, x1, y1) in the same unrotated space.
pub fn validate(
    x: f64,
    y: f64,
    width: f64,
    height: f64,
    crop: (f64, f64, f64, f64),
) -> Result<Placement, AppearanceError> {
    if !x.is_finite() || !y.is_finite() || !width.is_finite() || !height.is_finite() {
        return Err(AppearanceError::InvalidRectangle);
    }
    if width <= 0.0 || height <= 0.0 {
        return Err(AppearanceError::InvalidRectangle);
    }
    let (x0, y0, x1, y1) = crop;
    if x < x0 - 1e-9 || y < y0 - 1e-9 || x + width > x1 + 1e-9 || y + height > y1 + 1e-9 {
        return Err(AppearanceError::InvalidRectangle);
    }
    Ok(Placement {
        x,
        y,
        width,
        height,
    })
}

/// The composed text lines for one appearance, in display order.
pub struct AppearanceText {
    pub lines: Vec<String>,
}

/// Compose the appearance lines: the mandatory signer line first, then
/// optional reason/location, then the honest claimed-time line. The time
/// is caller-supplied claimed local time — never labelled as trusted.
pub fn compose(
    signer_label: &str,
    reason: Option<&str>,
    location: Option<&str>,
    claimed_time: &str,
) -> AppearanceText {
    let mut lines = vec![format!("Digitally signed by: {signer_label}")];
    if let Some(reason) = reason.filter(|r| !r.is_empty()) {
        lines.push(format!("Reason: {reason}"));
    }
    if let Some(location) = location.filter(|l| !l.is_empty()) {
        lines.push(format!("Location: {location}"));
    }
    lines.push(format!("Date: {claimed_time} (claimed local time)"));
    AppearanceText { lines }
}

/// Minimum legible font size in points — below this, refuse rather than
/// produce unreadable microprint.
const MIN_FONT_SIZE: f64 = 4.0;
/// Margin inside the rectangle, in points.
const MARGIN: f64 = 2.0;
/// Line spacing factor.
const LEADING: f64 = 1.25;

/// One laid-out line: mapped glyphs plus baseline position.
pub type LaidLine = (Vec<(u16, u32)>, f64, f64);

/// Laid-out text: font size plus per-line glyph-mapped content and its
/// baseline position inside the appearance bounding box.
pub struct Layout {
    pub font_size: f64,
    /// (mapped glyphs, baseline x, baseline y) per line.
    pub lines: Vec<LaidLine>,
}

/// Lay out the composed lines inside the rectangle. Font size shrinks
/// from the height-derived maximum until every line fits the width and
/// the stack fits the height; below the legibility floor, refuse.
pub fn layout(
    font: &EmbeddedFont,
    text: &AppearanceText,
    rect: &Placement,
) -> Result<Layout, AppearanceError> {
    let usable_width = rect.width - 2.0 * MARGIN;
    let usable_height = rect.height - 2.0 * MARGIN;
    if usable_width <= 1.0 || usable_height <= 1.0 {
        return Err(AppearanceError::TooSmall);
    }
    let mapped: Vec<Vec<(u16, u32)>> = text
        .lines
        .iter()
        .map(|line| font.map_text(line))
        .collect::<Result<_, _>>()
        .map_err(|_| AppearanceError::UncoverableText)?;
    // Width of each line in em units — multiplied by the font size, the
    // rendered width in points.
    let widths: Vec<f64> = mapped
        .iter()
        .map(|glyphs| font.text_width(glyphs) as f64 / font.units_per_em as f64)
        .collect();
    let mut size = (usable_height / (text.lines.len() as f64 * LEADING)).min(usable_height);
    loop {
        let fits_width = widths.iter().all(|em| em * size <= usable_width);
        if fits_width && size >= MIN_FONT_SIZE {
            break;
        }
        size *= 0.92;
        if size < MIN_FONT_SIZE {
            return Err(AppearanceError::TooSmall);
        }
    }
    let line_height = size * LEADING;
    let stack_height = line_height * text.lines.len() as f64;
    let top = MARGIN + (usable_height - stack_height) / 2.0 + size;
    let lines = mapped
        .into_iter()
        .enumerate()
        .map(|(index, glyphs)| {
            let baseline = rect.height - top - index as f64 * line_height;
            (glyphs, MARGIN, baseline)
        })
        .collect();
    Ok(Layout {
        font_size: size,
        lines,
    })
}

/// Build the content stream for the appearance XObject: hex-encoded
/// Identity-H glyph runs. `font_resource` is the resource name used
/// inside the stream.
pub fn content_stream(layout: &Layout, font_resource: &str) -> Vec<u8> {
    let mut stream = String::from("BT\n");
    let _ = writeln!(stream, "/{font_resource} {} Tf", layout.font_size);
    for (glyphs, x, y) in &layout.lines {
        let mut hex = String::new();
        for (glyph, _) in glyphs {
            let _ = write!(hex, "{glyph:04X}");
        }
        let _ = writeln!(stream, "1 0 0 1 {x:.3} {y:.3} Tm <{hex}> Tj");
    }
    stream.push_str("ET\n");
    stream.into_bytes()
}

/// PDF width value in thousandths of em for one glyph.
fn pdf_width(font: &EmbeddedFont, glyph: u16) -> u32 {
    (font.width(glyph) as u32 * 1000 + font.units_per_em as u32 / 2) / font.units_per_em as u32
}

fn scale1000(font: &EmbeddedFont, value: i16) -> i32 {
    (value as i32 * 1000 + font.units_per_em as i32 / 2) / font.units_per_em as i32
}

/// The ToUnicode CMap mapping used CIDs back to Unicode for extraction.
pub fn to_unicode_cmap(used: &[(u16, u32)]) -> Vec<u8> {
    let mut pairs: Vec<(u16, u32)> = used.to_vec();
    pairs.sort_by_key(|(glyph, _)| *glyph);
    pairs.dedup_by_key(|(glyph, _)| *glyph);
    let mut out = String::from(
        "/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n\
         /CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n\
         /CMapName /Adobe-Identity-UCS def\n/CMapType 2 def\n\
         1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n",
    );
    for chunk in pairs.chunks(100) {
        let _ = writeln!(out, "{} beginbfchar", chunk.len());
        for (glyph, code) in chunk {
            let _ = writeln!(out, "<{glyph:04X}> <{code:04X}>");
        }
        out.push_str("endbfchar\n");
    }
    out.push_str("endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend\n");
    out.into_bytes()
}

/// The /W array covering exactly the used glyphs.
pub fn widths_array(font: &EmbeddedFont, used: &[(u16, u32)]) -> String {
    let mut glyphs: Vec<u16> = used.iter().map(|(glyph, _)| *glyph).collect();
    glyphs.sort_unstable();
    glyphs.dedup();
    let mut out = String::from("[");
    for glyph in glyphs {
        let _ = write!(out, "{glyph} [{}] ", pdf_width(font, glyph));
    }
    out.push(']');
    out
}

/// The font descriptor dictionary body (without object framing). The
/// caller supplies the FontFile2 object reference.
pub fn font_descriptor(font: &EmbeddedFont, fontfile_ref: &str) -> String {
    format!(
        "<< /Type /FontDescriptor /FontName /SignetEmbedded /Flags 4 \
         /FontBBox [{} {} {} {}] /ItalicAngle 0 /Ascent {} /Descent {} \
         /CapHeight {} /StemV 80 /FontFile2 {fontfile_ref} >>",
        scale1000(font, font.bbox.0),
        scale1000(font, font.bbox.1),
        scale1000(font, font.bbox.2),
        scale1000(font, font.bbox.3),
        scale1000(font, font.ascent),
        scale1000(font, font.descent),
        scale1000(font, font.ascent),
    )
}

/// Collect every (glyph, codepoint) pair used by a layout — the exact
/// set the font objects must cover.
pub fn used_glyphs(layout: &Layout) -> Vec<(u16, u32)> {
    layout
        .lines
        .iter()
        .flat_map(|(glyphs, _, _)| glyphs.iter().copied())
        .collect()
}
