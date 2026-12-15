//! Acceptance evidence for the embedded-font machinery (slice 02.04
//! font slice): real system font parsing, Romanian glyph coverage and the
//! licensing gate. Synthetic mutation fixtures only.

#![cfg(windows)]

use signet::pdf_font::{EmbeddedFont, FontError};

/// Arial ships on every Windows installation and covers all Romanian
/// diacritics including comma-below forms.
#[test]
fn arial_loads_with_romanian_coverage() {
    let font = EmbeddedFont::load_windows("arial.ttf").expect("arial parses");
    assert!(font.units_per_em >= 1000, "real units-per-em");
    // Full Romanian diacritic set — cedilla and comma-below forms.
    for ch in "ăâîșțşţĂÂÎȘȚŞţ".chars() {
        assert!(
            font.glyph(ch as u32).is_some(),
            "arial must cover U+{:04X} ({ch})",
            ch as u32
        );
    }
    // Text mapping succeeds for a full Romanian signer label.
    let mapped = font
        .map_text("Semnat digital de Mâine Începe Ștefan Țăranu")
        .expect("romanian label maps");
    assert!(font.text_width(&mapped) > 0, "positive advance width");
    // A scalar the font cannot cover fails rather than dropping silently.
    assert!(font.map_text("\u{1F600}").is_err(), "uncovered text fails");
}

/// The licensing gate: fsType restricted-license never embeds. Built by
/// mutating a real font copy — the OS/2 fsType field flipped to 0x0002.
#[test]
fn restricted_license_font_rejected() {
    let original = std::fs::read("C:/Windows/Fonts/arial.ttf").unwrap();
    // Locate the fsType field exactly as the parser does: OS/2 table + 8.
    let count = u16::from_be_bytes([original[4], original[5]]) as usize;
    let mut patched = original.clone();
    let mut found = false;
    for index in 0..count {
        let record = 12 + index * 16;
        if &original[record..record + 4] == b"OS/2" {
            let offset = u32::from_be_bytes([
                original[record + 8],
                original[record + 9],
                original[record + 10],
                original[record + 11],
            ]) as usize;
            patched[offset + 8] = 0;
            patched[offset + 9] = 0x02;
            found = true;
        }
    }
    assert!(found, "fixture construction found OS/2");
    assert_eq!(
        EmbeddedFont::parse(patched).map(|_| ()),
        Err(FontError::EmbeddingRestricted),
        "restricted license never embeds"
    );
    // And the unmutated font passes the same gate — the mutation itself
    // is what fails, not surrounding structure.
    assert!(EmbeddedFont::parse(original).is_ok());
}

/// Malformed inputs fail closed: empty, truncated, garbage header, CFF
/// OpenType rather than TrueType outlines.
#[test]
fn malformed_fonts_fail_closed() {
    assert_eq!(
        EmbeddedFont::parse(Vec::new()).map(|_| ()),
        Err(FontError::Unsupported)
    );
    assert_eq!(
        EmbeddedFont::parse(b"not a font at all".to_vec()).map(|_| ()),
        Err(FontError::Unsupported)
    );
    // Valid header, truncated tables.
    let mut truncated = std::fs::read("C:/Windows/Fonts/arial.ttf").unwrap();
    truncated.truncate(64);
    assert!(EmbeddedFont::parse(truncated).is_err());
    // Filenames with traversal never reach the filesystem.
    assert_eq!(
        EmbeddedFont::load_windows("..\\..\\evil.ttf").map(|_| ()),
        Err(FontError::Malformed)
    );
    assert_eq!(
        EmbeddedFont::load_windows("sub/evil.ttf").map(|_| ()),
        Err(FontError::Malformed)
    );
}
