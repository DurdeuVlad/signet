//! Acceptance evidence for visible appearance construction (slice 02.04
//! appearance slice): rectangle validation before token use, legible
//! Romanian layout, font object construction.

#![cfg(windows)]

use signet::pdf_appearance::{
    AppearanceError, compose, content_stream, font_descriptor, layout, to_unicode_cmap,
    used_glyphs, validate, widths_array,
};
use signet::pdf_font::EmbeddedFont;

const CROP: (f64, f64, f64, f64) = (0.0, 0.0, 612.0, 792.0);

/// P03 geometry: invalid page rectangles reject before anything else.
#[test]
fn invalid_rectangles_reject() {
    // NaN and infinity.
    assert_eq!(
        validate(f64::NAN, 10.0, 100.0, 30.0, CROP),
        Err(AppearanceError::InvalidRectangle)
    );
    assert_eq!(
        validate(10.0, 10.0, f64::INFINITY, 30.0, CROP),
        Err(AppearanceError::InvalidRectangle)
    );
    // Zero and negative dimensions.
    assert!(validate(10.0, 10.0, 0.0, 30.0, CROP).is_err());
    assert!(validate(10.0, 10.0, 100.0, -5.0, CROP).is_err());
    // Out of bounds: negative origin, spilling past the crop box.
    assert!(validate(-1.0, 10.0, 100.0, 30.0, CROP).is_err());
    assert!(validate(600.0, 10.0, 100.0, 30.0, CROP).is_err());
    assert!(validate(10.0, 780.0, 100.0, 30.0, CROP).is_err());
    // Nonzero-origin crop boxes validate in their own space.
    let offset_crop = (50.0, 80.0, 450.0, 380.0);
    assert!(validate(60.0, 90.0, 100.0, 30.0, offset_crop).is_ok());
    assert!(validate(10.0, 10.0, 100.0, 30.0, offset_crop).is_err());
    // Exactly filling the crop box is legal.
    assert!(validate(0.0, 0.0, 612.0, 792.0, CROP).is_ok());
}

/// The composition contract: signer line mandatory, optionals present
/// when given, time honestly labelled as claimed.
#[test]
fn composition_is_honest() {
    let text = compose("Mâine Ștefan", Some("Aprobare"), None, "2024-01-15 10:30");
    assert_eq!(text.lines[0], "Digitally signed by: Mâine Ștefan");
    assert!(text.lines.iter().any(|l| l == "Reason: Aprobare"));
    assert!(!text.lines.iter().any(|l| l.starts_with("Location")));
    let time_line = text.lines.last().unwrap();
    assert!(time_line.contains("2024-01-15 10:30"));
    assert!(
        time_line.contains("claimed"),
        "the clock is honestly claimed, never trusted"
    );
}

/// Legible layout with full Romanian diacritics: real font, real metrics,
/// text fits and never clips below the legibility floor.
#[test]
fn romanian_layout_is_legible() {
    let font = EmbeddedFont::load_windows("arial.ttf").unwrap();
    let text = compose(
        "Ștefan Țăranu Îş",
        Some("Aprobare document înștiințare"),
        Some("București"),
        "2024-01-15 10:30",
    );
    let rect = validate(36.0, 36.0, 200.0, 60.0, CROP).unwrap();
    let laid = layout(&font, &text, &rect).expect("layout succeeds");
    assert!(
        laid.font_size >= 4.0,
        "never below the legibility floor: {}",
        laid.font_size
    );
    assert_eq!(laid.lines.len(), 4, "all four lines laid out");
    // Every baseline sits inside the rectangle.
    for (_, x, y) in &laid.lines {
        assert!(*x >= 0.0 && *y >= 0.0 && *y <= rect.height);
    }
    // The content stream is valid Identity-H glyph runs.
    let stream = String::from_utf8(content_stream(&laid, "F1")).unwrap();
    assert!(stream.contains("BT"));
    assert!(stream.contains("/F1"));
    // Tiny rectangles refuse rather than producing illegible microprint.
    let tiny = validate(36.0, 36.0, 12.0, 6.0, CROP).unwrap();
    assert_eq!(
        layout(&font, &text, &tiny).map(|_| ()),
        Err(AppearanceError::TooSmall)
    );
    // Text the font cannot cover fails rather than dropping glyphs.
    let mut bad = compose("ok", None, None, "t");
    bad.lines[0] = "emoji \u{1F600} here".into();
    assert_eq!(
        layout(&font, &bad, &rect).map(|_| ()),
        Err(AppearanceError::UncoverableText)
    );
}

/// Font objects: widths and ToUnicode cover exactly the used glyphs, the
/// descriptor scales to thousandths of em.
#[test]
fn font_objects_cover_used_glyphs() {
    let font = EmbeddedFont::load_windows("arial.ttf").unwrap();
    let text = compose("Aâ", None, None, "t");
    let rect = validate(36.0, 36.0, 200.0, 60.0, CROP).unwrap();
    let laid = layout(&font, &text, &rect).unwrap();
    let used = used_glyphs(&laid);
    assert!(!used.is_empty());
    let widths = widths_array(&font, &used);
    assert!(widths.starts_with('[') && widths.ends_with(']'));
    // Every used glyph appears in the widths array.
    let mut glyphs: Vec<u16> = used.iter().map(|(g, _)| *g).collect();
    glyphs.sort_unstable();
    glyphs.dedup();
    for glyph in glyphs {
        assert!(
            widths.contains(&format!("{glyph} [")),
            "widths cover glyph {glyph}"
        );
    }
    let cmap = String::from_utf8(to_unicode_cmap(&used)).unwrap();
    assert!(cmap.contains("beginbfchar"));
    let descriptor = font_descriptor(&font, "10 0 R");
    assert!(descriptor.contains("/FontFile2 10 0 R"));
    assert!(descriptor.contains("/Flags 4"));
}
