//! Visible signature revision preparation (slice 02.04 integration).
//!
//! Extends the invisible writer with the widget annotation the visible
//! form requires: an appearance XObject carrying the composed text
//! layout, the embedded-font object tree, and a rewritten page object
//! whose /Annots includes the widget. All validation — page existence,
//! rectangle geometry, font licensing and coverage — completes before
//! any object is built, so a rejected input can never reach token use.
//! Rotation needs no compensation: viewers rotate annotations together
//! with page content, so upright annotation-space text is upright in
//! the final view.

use crate::pdf_appearance::{self, Layout, Placement};
use crate::pdf_font::EmbeddedFont;
use crate::pdf_signwrite::{
    CMS_HOLE_BYTES, ObjectToWrite, PreparedRevision, WriteError, random_bytes, serialize_dictionary,
};
use lopdf::{Document, Object};
use std::fmt::Write as _;

/// Everything needed to draw one appearance, resolved and validated
/// upstream: the layout, the font, the placement and the target page.
pub struct AppearanceSpec<'a> {
    pub font: &'a EmbeddedFont,
    pub layout: &'a Layout,
    pub placement: Placement,
    /// 1-based page number.
    pub page: u32,
}

/// One numeric box entry resolved through the page-tree inheritance
/// chain — same discipline as the preview path.
fn inherited_box(document: &Document, page_id: (u32, u16), key: &[u8]) -> Option<Vec<f64>> {
    let mut current = Some(page_id);
    while let Some(id) = current {
        let dict = document.get_object(id).ok()?.as_dict().ok()?;
        if let Ok(object) = dict.get(key) {
            let array = match object {
                Object::Array(items) => Some(items.clone()),
                Object::Reference(reference) => document
                    .get_object(*reference)
                    .ok()?
                    .as_array()
                    .ok()
                    .cloned(),
                _ => None,
            };
            if let Some(items) = array {
                let values: Vec<f64> = items
                    .iter()
                    .filter_map(|item| match item {
                        Object::Integer(value) => Some(*value as f64),
                        Object::Real(value) => Some(*value as f64),
                        _ => None,
                    })
                    .collect();
                if values.len() == 4 && values.iter().all(|v| v.is_finite()) {
                    return Some(values);
                }
            }
        }
        current = match dict.get(b"Parent").ok()? {
            Object::Reference(parent) => Some(*parent),
            _ => None,
        };
    }
    None
}

/// Build a stream object body: dictionary framing plus binary content.
fn stream_object(dictionary_entries: &str, content: &[u8]) -> Vec<u8> {
    let mut body = format!(
        "<< {dictionary_entries} /Length {} >>\nstream\n",
        content.len()
    )
    .into_bytes();
    body.extend_from_slice(content);
    body.extend_from_slice(b"\nendstream");
    body
}

/// Prepare a visible signature revision. On top of the invisible
/// preparation this validates page and geometry, then emits the widget,
/// appearance and font objects plus the rewritten page. Field-name and
/// signing-time validation match the invisible path exactly.
pub fn prepare_visible_revision(
    input: &[u8],
    field_name: &str,
    signing_time: &str,
    appearance: &AppearanceSpec,
) -> Result<PreparedRevision, WriteError> {
    if !field_name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err(WriteError::InvalidFieldName);
    }
    if signing_time.len() > 32
        || !signing_time
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'+' | b'-' | b'\''))
    {
        return Err(WriteError::InvalidFieldName);
    }
    let document = Document::load_mem(input).map_err(|_| WriteError::Unsupported)?;
    if document.trailer.has(b"Encrypt") {
        return Err(WriteError::Unsupported);
    }
    // Page existence and geometry validation before any object work —
    // invalid page or rectangle fails before token use upstream.
    let pages = document.get_pages();
    let page_id = *pages.get(&appearance.page).ok_or(WriteError::Unsupported)?;
    let crop = inherited_box(&document, page_id, b"CropBox")
        .or_else(|| inherited_box(&document, page_id, b"MediaBox"))
        .ok_or(WriteError::Unsupported)?;
    // The contract rectangle is crop-relative: origin at the lower-left
    // of the unrotated crop box. Validation happens in that relative
    // space; the embedded annotation rectangle is translated into the
    // page's user space by the crop origin — matching the preview path's
    // coordinate discipline exactly.
    let crop_width = crop[2] - crop[0];
    let crop_height = crop[3] - crop[1];
    pdf_appearance::validate(
        appearance.placement.x,
        appearance.placement.y,
        appearance.placement.width,
        appearance.placement.height,
        (0.0, 0.0, crop_width, crop_height),
    )
    .map_err(|_| WriteError::Unsupported)?;
    let absolute = pdf_appearance::Placement {
        x: appearance.placement.x + crop[0],
        y: appearance.placement.y + crop[1],
        width: appearance.placement.width,
        height: appearance.placement.height,
    };

    let reference = |key: &[u8]| -> Result<(u32, u16), WriteError> {
        document
            .trailer
            .get(key)
            .ok()
            .and_then(|object| object.as_reference().ok())
            .ok_or(WriteError::Unsupported)
    };
    let root = reference(b"Root")?;
    let info = reference(b"Info").ok();

    // Object allocation: signature, widget, appearance, font tree
    // (Type0, CIDFont, descriptor, font file, ToUnicode) — then acroform
    // and possibly an annots array object.
    let signature_id = (document.max_id + 1, 0u16);
    let widget_id = (document.max_id + 2, 0u16);
    let ap_id = (document.max_id + 3, 0u16);
    let type0_id = (document.max_id + 4, 0u16);
    let cidfont_id = (document.max_id + 5, 0u16);
    let descriptor_id = (document.max_id + 6, 0u16);
    let fontfile_id = (document.max_id + 7, 0u16);
    let tounicode_id = (document.max_id + 8, 0u16);
    let mut next_free = document.max_id + 9;

    let catalog = document
        .get_object(root)
        .map_err(|_| WriteError::Unsupported)?
        .as_dict()
        .map_err(|_| WriteError::Unsupported)?
        .clone();
    let (acroform_id, acroform_created) = match catalog.get(b"AcroForm").ok() {
        None => {
            let id = (next_free, 0u16);
            next_free += 1;
            (id, true)
        }
        Some(object) => match object {
            Object::Reference(id) => (*id, false),
            _ => return Err(WriteError::Unsupported),
        },
    };

    // The page rewrite: /Annots absent creates, direct array appends,
    // indirect array rewrites that object. Anything else fails closed.
    let page_dict = document
        .get_object(page_id)
        .map_err(|_| WriteError::Unsupported)?
        .as_dict()
        .map_err(|_| WriteError::Unsupported)?
        .clone();
    let mut rewritten_page = page_dict.clone();
    let mut annots_new: Option<((u32, u16), Vec<Object>)> = None;
    let widget_ref = Object::Reference(widget_id);
    match page_dict.get(b"Annots").ok() {
        None => {
            rewritten_page.set("Annots", Object::Array(vec![widget_ref]));
        }
        Some(Object::Array(items)) => {
            let mut items = items.clone();
            items.push(widget_ref);
            rewritten_page.set("Annots", Object::Array(items));
        }
        Some(Object::Reference(annots_id)) => {
            // Copy-on-write, never in-place: an indirect array may be
            // shared with other pages (template duplication), and
            // rewriting it would leak the widget onto every sharer. A
            // fresh array object carries the appended entries; only the
            // signing page points at it.
            let existing = document
                .get_object(*annots_id)
                .map_err(|_| WriteError::Unsupported)?
                .as_array()
                .map_err(|_| WriteError::Unsupported)?
                .clone();
            let mut items = existing;
            items.push(widget_ref);
            let fresh_array_id = (next_free, 0u16);
            next_free += 1;
            rewritten_page.set("Annots", Object::Reference(fresh_array_id));
            annots_new = Some((fresh_array_id, items));
        }
        _ => return Err(WriteError::Unsupported),
    }

    let highest_id = next_free - 1;

    // Font objects: Identity-H with CIDToGIDMap identity, widths and
    // ToUnicode covering exactly the layout's glyphs.
    let used = pdf_appearance::used_glyphs(appearance.layout);
    let fontfile_body = stream_object(
        &format!("/Length1 {}", appearance.font.data.len()),
        &appearance.font.data,
    );
    let descriptor_body = pdf_appearance::font_descriptor(
        appearance.font,
        &format!("{} {} R", fontfile_id.0, fontfile_id.1),
    );
    let cidfont_body = format!(
        "<< /Type /Font /Subtype /CIDFontType2 /BaseFont /SignetEmbedded \
         /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> \
         /FontDescriptor {} {} R /W {} /CIDToGIDMap /Identity >>",
        descriptor_id.0,
        descriptor_id.1,
        pdf_appearance::widths_array(appearance.font, &used),
    );
    let type0_body = format!(
        "<< /Type /Font /Subtype /Type0 /BaseFont /SignetEmbedded /Encoding /Identity-H \
         /DescendantFonts [{} {} R] /ToUnicode {} {} R >>",
        cidfont_id.0, cidfont_id.1, tounicode_id.0, tounicode_id.1,
    );
    let tounicode_body = stream_object("", &pdf_appearance::to_unicode_cmap(&used));

    // The appearance XObject: BBox matches the rectangle, the content is
    // the laid-out Identity-H glyph runs.
    let placement = &absolute;
    let content = pdf_appearance::content_stream(appearance.layout, "F1");
    let ap_body = stream_object(
        &format!(
            "/Type /XObject /Subtype /Form /BBox [0 0 {} {}] \
             /Resources << /Font << /F1 {} {} R >> >>",
            placement.width, placement.height, type0_id.0, type0_id.1,
        ),
        &content,
    );

    let signature_parts = |byte_range: [u64; 4]| -> (String, String) {
        let prefix = format!(
            "<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached\n\
             /M ({signing_time})\n\
             /ByteRange [{} {} {} {}]\n\
             /Contents <",
            byte_range[0], byte_range[1], byte_range[2], byte_range[3],
        );
        (prefix, ">\n>>".to_string())
    };

    // Widget annotation: the signature field IS the widget in visible
    // mode, carrying rectangle, appearance and print flag.
    let mut rect = String::new();
    let _ = write!(
        rect,
        "[{} {} {} {}]",
        placement.x,
        placement.y,
        placement.x + placement.width,
        placement.y + placement.height
    );
    let widget_body = format!(
        "<< /FT /Sig /T ({field_name}) /V {} {} R /Type /Annot /Subtype /Widget \
         /Rect {rect} /F 4 /P {} {} R /AP << /N {} {} R >> >>",
        signature_id.0, signature_id.1, page_id.0, page_id.1, ap_id.0, ap_id.1,
    );

    let acroform_body = if acroform_created {
        format!(
            "<< /Fields [{} {} R] /SigFlags 3 /DA (/Helv 0 Tf 0 g) >>",
            widget_id.0, widget_id.1
        )
    } else {
        let existing_id = {
            match catalog.get(b"AcroForm").ok() {
                Some(Object::Reference(id)) => *id,
                _ => return Err(WriteError::Unsupported),
            }
        };
        let existing = document
            .get_object(existing_id)
            .map_err(|_| WriteError::Unsupported)?
            .as_dict()
            .map_err(|_| WriteError::Unsupported)?
            .clone();
        let mut fields = existing
            .get(b"Fields")
            .ok()
            .and_then(|object| object.as_array().ok().cloned())
            .ok_or(WriteError::Unsupported)?;
        if !fields
            .iter()
            .all(|item| matches!(item, Object::Reference(_)))
        {
            return Err(WriteError::Unsupported);
        }
        fields.push(Object::Reference(widget_id));
        let mut entries = existing;
        entries.set("Fields", Object::Array(fields));
        entries.set("SigFlags", Object::Integer(3));
        serialize_dictionary(&entries)?
    };

    let permanent_id = document
        .trailer
        .get(b"ID")
        .ok()
        .and_then(|object| object.as_array().ok())
        .and_then(|array| array.first())
        .and_then(|object| object.as_str().ok())
        .map(|bytes| bytes.to_vec());
    let fresh_id = random_bytes(16)?;

    let mut byte_range = [0u64, 1, 1, 1];
    for _ in 0..6 {
        let (prefix, suffix) = signature_parts(byte_range);
        let hole_offset = prefix.len();
        let signature_body = format!("{prefix}{}{suffix}", "0".repeat(CMS_HOLE_BYTES * 2));
        let mut objects = vec![
            ObjectToWrite {
                id: signature_id,
                body: signature_body.into_bytes(),
                hole_offset: Some(hole_offset),
            },
            ObjectToWrite {
                id: widget_id,
                body: widget_body.clone().into_bytes(),
                hole_offset: None,
            },
            ObjectToWrite {
                id: ap_id,
                body: ap_body.clone(),
                hole_offset: None,
            },
            ObjectToWrite {
                id: type0_id,
                body: type0_body.clone().into_bytes(),
                hole_offset: None,
            },
            ObjectToWrite {
                id: cidfont_id,
                body: cidfont_body.clone().into_bytes(),
                hole_offset: None,
            },
            ObjectToWrite {
                id: descriptor_id,
                body: descriptor_body.clone().into_bytes(),
                hole_offset: None,
            },
            ObjectToWrite {
                id: fontfile_id,
                body: fontfile_body.clone(),
                hole_offset: None,
            },
            ObjectToWrite {
                id: tounicode_id,
                body: tounicode_body.clone(),
                hole_offset: None,
            },
            ObjectToWrite {
                id: acroform_id,
                body: acroform_body.clone().into_bytes(),
                hole_offset: None,
            },
            ObjectToWrite {
                id: page_id,
                body: serialize_dictionary(&rewritten_page)
                    .map_err(|e| match e {
                        WriteError::Unsupported => WriteError::Unsupported,
                        other => other,
                    })?
                    .into_bytes(),
                hole_offset: None,
            },
        ];
        if let Some((annots_id, items)) = &annots_new {
            objects.push(ObjectToWrite {
                id: *annots_id,
                body: {
                    let mut body = String::from("[");
                    for item in items {
                        body.push_str(&match item {
                            Object::Reference(id) => format!(" {} {} R", id.0, id.1),
                            _ => return Err(WriteError::Unsupported),
                        });
                    }
                    body.push_str(" ]");
                    body.into_bytes()
                },
                hole_offset: None,
            });
        }
        if acroform_created {
            let mut rewritten = catalog.clone();
            rewritten.set("AcroForm", Object::Reference(acroform_id));
            objects.push(ObjectToWrite {
                id: root,
                body: serialize_dictionary(&rewritten)?.into_bytes(),
                hole_offset: None,
            });
        }
        // Degenerate-input guard: two writes to one object id would emit
        // a malformed xref. Fail closed rather than corrupting.
        {
            let mut ids: Vec<(u32, u16)> = objects.iter().map(|object| object.id).collect();
            ids.sort_unstable();
            if ids.windows(2).any(|pair| pair[0] == pair[1]) {
                return Err(WriteError::Unsupported);
            }
        }
        let built = crate::pdf_signwrite::layout(
            input,
            &document,
            &objects,
            root,
            info,
            highest_id,
            permanent_id.as_deref(),
            &fresh_id,
        );
        let total = built.bytes.len() as u64;
        let final_range = [
            0u64,
            built.hole_start as u64 - 1,
            built.hole_end as u64 + 1,
            total - (built.hole_end as u64 + 1),
        ];
        if final_range == byte_range {
            return Ok(PreparedRevision {
                bytes: built.bytes,
                hole_start: built.hole_start,
                hole_end: built.hole_end,
                byte_range: final_range,
            });
        }
        byte_range = final_range;
    }
    Err(WriteError::Unsupported)
}
