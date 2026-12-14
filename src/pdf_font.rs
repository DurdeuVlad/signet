//! TrueType font loading for visible signature appearances (slice 02.04).
//!
//! Romanian diacritics — including comma-below ș/ț absent from WinAnsi —
//! require an embedded Unicode font. Following the established practice of
//! every PDF producer (Acrobat, PDFsharp, iText), fonts are loaded from
//! the system at runtime and embedding is gated on the font's own fsType
//! licensing bits: the fsType mechanism is exactly the industry's
//! redistribution-permission contract for embedded copies. A
//! restricted-license font (fsType bit 0x0002) is never embedded. Full
//! embedding without subsetting is the deliberate simplicity trade-off —
//! the file grows by the font size; subsetting is a documented future
//! optimization, not a correctness requirement.

use std::path::Path;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FontError {
    /// File unreadable, truncated or structurally malformed.
    Malformed,
    /// fsType declares restricted-license embedding — never embedded.
    EmbeddingRestricted,
    /// Required tables absent or the Unicode cmap is missing.
    Unsupported,
}

impl FontError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::Malformed => "font-malformed",
            Self::EmbeddingRestricted => "font-embedding-restricted",
            Self::Unsupported => "font-unsupported",
        }
    }
}

/// A parsed TrueType font: the raw bytes for embedding plus the metrics
/// and Unicode mapping needed for layout and PDF width tables.
pub struct EmbeddedFont {
    /// Complete original font file bytes — embedded as FontFile2.
    pub data: Vec<u8>,
    /// Units per em from the head table.
    pub units_per_em: u16,
    /// Unicode scalar → glyph ID, sorted by scalar for binary search.
    cmap: Vec<(u32, u16)>,
    /// Glyph ID → advance width in font units.
    widths: Vec<u16>,
    /// Ascent in font units (hhea).
    pub ascent: i16,
    /// Descent in font units (hhea, typically negative).
    pub descent: i16,
    /// Font bounding box in font units (head: xMin, yMin, xMax, yMax).
    pub bbox: (i16, i16, i16, i16),
}

fn u16be(data: &[u8], at: usize) -> Result<u16, FontError> {
    data.get(at..at + 2)
        .map(|b| u16::from_be_bytes([b[0], b[1]]))
        .ok_or(FontError::Malformed)
}

fn u32be(data: &[u8], at: usize) -> Result<u32, FontError> {
    data.get(at..at + 4)
        .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or(FontError::Malformed)
}

fn table(data: &[u8], tag: &[u8; 4]) -> Result<(usize, usize), FontError> {
    if data.len() < 12 {
        return Err(FontError::Malformed);
    }
    let count = u16be(data, 4)? as usize;
    for index in 0..count {
        let record = 12 + index * 16;
        if data.get(record..record + 4) == Some(&tag[..]) {
            let offset = u32be(data, record + 8)? as usize;
            let length = u32be(data, record + 12)? as usize;
            if offset
                .checked_add(length)
                .is_none_or(|end| end > data.len())
            {
                return Err(FontError::Malformed);
            }
            return Ok((offset, length));
        }
    }
    Err(FontError::Unsupported)
}

/// Parse a format-4 cmap subtable into sorted (codepoint, glyph) pairs.
fn parse_cmap4(data: &[u8], at: usize, length: usize) -> Result<Vec<(u32, u16)>, FontError> {
    let sub = data.get(at..at + length).ok_or(FontError::Malformed)?;
    if u16be(sub, 0)? != 4 {
        return Err(FontError::Unsupported);
    }
    let seg_count = u16be(sub, 6)? as usize / 2;
    if seg_count == 0 || seg_count > 4096 {
        return Err(FontError::Malformed);
    }
    let end_codes = 14;
    let start_codes = end_codes + seg_count * 2 + 2;
    let deltas = start_codes + seg_count * 2;
    let range_offsets = deltas + seg_count * 2;
    let mut pairs = Vec::new();
    for seg in 0..seg_count {
        let end = u16be(sub, end_codes + seg * 2)? as u32;
        let start = u16be(sub, start_codes + seg * 2)? as u32;
        let delta = u16be(sub, deltas + seg * 2)? as i32;
        let roffset_pos = range_offsets + seg * 2;
        let roffset = u16be(sub, roffset_pos)? as usize;
        // Defensive bound: no segment may span implausibly many codepoints.
        if end.saturating_sub(start) > 0x2000 {
            return Err(FontError::Malformed);
        }
        for code in start..end {
            if code == 0xFFFF {
                break;
            }
            let glyph = if roffset == 0 {
                ((code as i32 + delta) & 0xFFFF) as u16
            } else {
                let glyph_at = roffset_pos + roffset + ((code - start) as usize) * 2;
                let raw = match u16be(sub, glyph_at) {
                    Ok(value) => value as i32,
                    Err(_) => return Err(FontError::Malformed),
                };
                if raw == 0 {
                    0
                } else {
                    ((raw + delta) & 0xFFFF) as u16
                }
            };
            if glyph != 0 {
                pairs.push((code, glyph));
            }
        }
    }
    pairs.sort_by_key(|(code, _)| *code);
    Ok(pairs)
}

impl EmbeddedFont {
    /// Load and validate a TrueType file. Rejects malformed structure and
    /// restricted-license embedding before any use.
    pub fn load(path: &Path) -> Result<Self, FontError> {
        let data = std::fs::read(path).map_err(|_| FontError::Malformed)?;
        Self::parse(data)
    }

    /// A font file inside the Windows fonts directory by exact simple
    /// filename — no separators or traversal, no search path.
    pub fn load_windows(filename: &str) -> Result<Self, FontError> {
        if filename.is_empty() || filename.contains(['/', '\\']) || filename.contains("..") {
            return Err(FontError::Malformed);
        }
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
        Self::load(Path::new(&(root + "\\Fonts\\" + filename)))
    }

    pub fn parse(data: Vec<u8>) -> Result<Self, FontError> {
        if data.len() < 12 || u32be(&data, 0)? != 0x00010000 {
            // Only TrueType-outline 1.0 fonts — CFF OpenType is unsupported.
            return Err(FontError::Unsupported);
        }
        // Licensing gate first: restricted-license fonts never embed.
        let (os2, os2_len) = table(&data, b"OS/2")?;
        if os2_len < 10 {
            return Err(FontError::Malformed);
        }
        let fs_type = u16be(&data, os2 + 8)?;
        if fs_type & 0x0002 != 0 {
            return Err(FontError::EmbeddingRestricted);
        }
        let (head, _) = table(&data, b"head")?;
        let units_per_em = u16be(&data, head + 18)?;
        let bbox = (
            u16be(&data, head + 36)? as i16,
            u16be(&data, head + 38)? as i16,
            u16be(&data, head + 40)? as i16,
            u16be(&data, head + 42)? as i16,
        );
        let (hhea, _) = table(&data, b"hhea")?;
        let metric_count = u16be(&data, hhea + 34)? as usize;
        let ascent = u16be(&data, hhea + 4)? as i16;
        let descent = u16be(&data, hhea + 6)? as i16;
        let (maxp, _) = table(&data, b"maxp")?;
        let glyph_count = u16be(&data, maxp + 4)? as usize;
        let (hmtx, hmtx_len) = table(&data, b"hmtx")?;
        if metric_count == 0 || glyph_count == 0 || hmtx_len < metric_count * 4 {
            return Err(FontError::Malformed);
        }
        let mut widths = vec![0u16; glyph_count];
        for (glyph, slot) in widths.iter_mut().enumerate() {
            let at = hmtx
                + if glyph < metric_count {
                    glyph * 4
                } else {
                    (metric_count - 1) * 4
                };
            *slot = u16be(&data, at)?;
        }
        // Locate the format-4 Unicode cmap: platform 3 encoding 1 or 0.
        let (cmap_table, cmap_len) = table(&data, b"cmap")?;
        let sub_count = u16be(&data, cmap_table + 2)? as usize;
        let mut chosen = None;
        for index in 0..sub_count.min(64) {
            let record = cmap_table + 4 + index * 8;
            let platform = u16be(&data, record)?;
            let encoding = u16be(&data, record + 2)?;
            let offset = u32be(&data, record + 4)? as usize;
            if platform == 3
                && (encoding == 1 || encoding == 0)
                && offset < cmap_len
                && u16be(&data, cmap_table + offset)? == 4
            {
                chosen = Some(cmap_table + offset);
                break;
            }
        }
        let cmap_at = chosen.ok_or(FontError::Unsupported)?;
        let length = u16be(&data, cmap_at + 2)? as usize;
        let cmap = parse_cmap4(&data, cmap_at, length)?;
        if cmap.is_empty() {
            return Err(FontError::Unsupported);
        }
        Ok(Self {
            data,
            units_per_em,
            cmap,
            widths,
            ascent,
            descent,
            bbox,
        })
    }

    /// Glyph for a Unicode scalar, if the font covers it.
    pub fn glyph(&self, codepoint: u32) -> Option<u16> {
        self.cmap
            .binary_search_by_key(&codepoint, |(code, _)| *code)
            .ok()
            .map(|index| self.cmap[index].1)
    }

    /// Advance width of a glyph in font units.
    pub fn width(&self, glyph: u16) -> u16 {
        self.widths.get(glyph as usize).copied().unwrap_or(0)
    }

    /// Map text to (glyph, codepoint) pairs, failing on any uncovered
    /// scalar — layout never silently drops a Romanian diacritic.
    pub fn map_text(&self, text: &str) -> Result<Vec<(u16, u32)>, FontError> {
        text.chars()
            .map(|ch| {
                self.glyph(ch as u32)
                    .map(|glyph| (glyph, ch as u32))
                    .ok_or(FontError::Unsupported)
            })
            .collect()
    }

    /// Text width in font units for the mapped glyphs.
    pub fn text_width(&self, mapped: &[(u16, u32)]) -> u32 {
        mapped
            .iter()
            .map(|(glyph, _)| self.width(*glyph) as u32)
            .sum()
    }
}
