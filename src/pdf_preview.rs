use lopdf::{Document, Object};
use serde::Serialize;
use std::{collections::HashSet, path::Path};

use crate::{
    pdf_parse::{PdfParseError, load_document},
    pdf_sign::{COORDINATE_SPACE, MAX_USER_SPACE_UNITS, UNIT_SCALE, rect_within},
};

#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct DocumentPreview {
    pub sha256: String,
    pub page: u32,
    pub page_count: u32,
    pub crop_box_millionths: [i64; 4],
    pub rotate_degrees_clockwise: u16,
    pub user_unit_millionths: u64,
    pub coordinate_space: &'static str,
    pub placement_rect_millionths: Option<[u64; 4]>,
    pub rendering: &'static str,
    pub plan_status: &'static str,
    pub artifact_path: Option<String>,
    pub preview_not_signed: bool,
    pub token_access: bool,
    pub network_access: bool,
    pub persistent_write: bool,
}

#[derive(Debug)]
pub enum DocumentPreviewError {
    Pdf(PdfParseError),
    InvalidPage,
    GeometryUnsupported,
    InvalidPlacement,
}

impl DocumentPreviewError {
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Pdf(error) => error.reason(),
            Self::InvalidPage => "invalid-preview-page",
            Self::GeometryUnsupported => "pdf-page-geometry-unsupported",
            Self::InvalidPlacement => "invalid-signature-placement",
        }
    }
}

pub fn preview_document(
    path: &Path,
    page: u32,
    rect: Option<&str>,
) -> Result<DocumentPreview, DocumentPreviewError> {
    let (sha256, document) = load_document(path).map_err(DocumentPreviewError::Pdf)?;
    preview_loaded(&document, sha256, page, rect)
}

/// Geometry validation over an already-parsed document — callers holding
/// digest-bound bytes use this so every verdict applies to the same bytes.
pub fn preview_loaded(
    document: &Document,
    sha256: String,
    page: u32,
    rect: Option<&str>,
) -> Result<DocumentPreview, DocumentPreviewError> {
    validate_page_tree(document).ok_or(DocumentPreviewError::GeometryUnsupported)?;
    let pages = document.get_pages();
    let page_count = pages.len() as u32;
    let page_id = pages
        .get(&page)
        .copied()
        .ok_or(DocumentPreviewError::InvalidPage)?;
    let (crop_box, crop_width, crop_height, rotation, user_unit) =
        page_geometry(document, page_id).ok_or(DocumentPreviewError::GeometryUnsupported)?;
    let placement_rect_millionths = rect
        .map(|text| {
            rect_within(text, crop_width, crop_height).ok_or(DocumentPreviewError::InvalidPlacement)
        })
        .transpose()?;
    Ok(DocumentPreview {
        sha256,
        page,
        page_count,
        crop_box_millionths: crop_box,
        rotate_degrees_clockwise: rotation,
        user_unit_millionths: user_unit,
        coordinate_space: COORDINATE_SPACE,
        placement_rect_millionths,
        rendering: "not-performed",
        artifact_path: None,
        plan_status: "not-created",
        preview_not_signed: true,
        token_access: false,
        network_access: false,
        persistent_write: false,
    })
}

#[allow(clippy::type_complexity)]
fn page_geometry(
    document: &Document,
    page_id: (u32, u16),
) -> Option<([i64; 4], u64, u64, u16, u64)> {
    let media_object = inherited_entry(document, page_id, b"MediaBox").ok()??;
    let media = rectangle_millionths(document, media_object)?;
    let crop_object = inherited_entry(document, page_id, b"CropBox").ok()?;
    let declared_crop = match crop_object {
        Some(object) => rectangle_millionths(document, object)?,
        None => media,
    };
    let crop = intersect(media, declared_crop)?;
    let width = (crop[2] - crop[0]) as u64;
    let height = (crop[3] - crop[1]) as u64;
    let rotation = match inherited_entry(document, page_id, b"Rotate").ok()? {
        Some(object) => rotation_degrees(object)?,
        None => 0,
    };
    let page = document.get_dictionary(page_id).ok()?;
    let user_unit = match page.get(b"UserUnit").ok() {
        Some(object) => match resolved_entry(document, object).ok()? {
            Some(object) => {
                let value = millionths(object)?;
                u64::try_from(value).ok().filter(|value| *value > 0)?
            }
            None => UNIT_SCALE,
        },
        None => UNIT_SCALE,
    };
    Some((crop, width, height, rotation, user_unit))
}

fn validate_page_tree(document: &Document) -> Option<()> {
    let root = document
        .catalog()
        .ok()?
        .get(b"Pages")
        .ok()?
        .as_reference()
        .ok()?;
    let mut seen = HashSet::new();
    validate_page_node(document, root, &mut seen, 0).map(|_| ())
}

fn validate_page_node(
    document: &Document,
    node: (u32, u16),
    seen: &mut HashSet<(u32, u16)>,
    depth: usize,
) -> Option<usize> {
    if depth > 256 || !seen.insert(node) {
        return None;
    }
    let dictionary = document.get_dictionary(node).ok()?;
    if dictionary.get_type().ok()? != b"Pages" {
        return None;
    }
    let count = dictionary.get(b"Count").ok()?.as_i64().ok()?;
    if count < 0 {
        return None;
    }
    let kids = dictionary
        .get_deref(b"Kids", document)
        .ok()?
        .as_array()
        .ok()?;
    if kids.is_empty() {
        return None;
    }
    let mut leaves = 0usize;
    for kid in kids {
        let kid_id = kid.as_reference().ok()?;
        let child = document.get_dictionary(kid_id).ok()?;
        if child.get(b"Parent").ok()?.as_reference().ok()? != node {
            return None;
        }
        match child.get_type().ok()? {
            b"Page" => {
                if !seen.insert(kid_id) {
                    return None;
                }
                leaves += 1;
            }
            b"Pages" => leaves += validate_page_node(document, kid_id, seen, depth + 1)?,
            _ => return None,
        }
    }
    (count as usize == leaves).then_some(leaves)
}

fn resolved_entry<'a>(
    document: &'a Document,
    object: &'a Object,
) -> Result<Option<&'a Object>, ()> {
    if matches!(object, Object::Null) {
        return Ok(None);
    }
    if let Object::Reference(id) = object
        && !document.objects.contains_key(id)
    {
        return Ok(None);
    }
    match resolved(document, object) {
        Some(Object::Null) => Ok(None),
        Some(value) => Ok(Some(value)),
        None => Err(()),
    }
}

fn inherited_entry<'a>(
    document: &'a Document,
    page_id: (u32, u16),
    key: &[u8],
) -> Result<Option<&'a Object>, ()> {
    let mut current = page_id;
    for _ in 0..64 {
        let dictionary = document.get_dictionary(current).map_err(|_| ())?;
        if let Ok(object) = dictionary.get(key)
            && let Some(value) = resolved_entry(document, object)?
        {
            return Ok(Some(value));
        }
        let Ok(parent) = dictionary.get(b"Parent") else {
            return Ok(None);
        };
        current = parent.as_reference().map_err(|_| ())?;
    }
    Err(())
}

fn rectangle_millionths(document: &Document, object: &Object) -> Option<[i64; 4]> {
    let array = object.as_array().ok()?;
    if array.len() != 4 {
        return None;
    }
    let mut values = [0i64; 4];
    for (index, item) in array.iter().enumerate() {
        values[index] = millionths(resolved(document, item)?)?;
    }
    Some([
        values[0].min(values[2]),
        values[1].min(values[3]),
        values[0].max(values[2]),
        values[1].max(values[3]),
    ])
}

fn resolved<'a>(document: &'a Document, object: &'a Object) -> Option<&'a Object> {
    document.dereference(object).ok().map(|(_, object)| object)
}

fn millionths(object: &Object) -> Option<i64> {
    let value = object.as_float().ok()?;
    if !value.is_finite() || value.fract() != 0.0 || value.abs() > MAX_USER_SPACE_UNITS as f32 {
        return None;
    }
    Some((f64::from(value) * UNIT_SCALE as f64).round() as i64)
}

fn intersect(media: [i64; 4], crop: [i64; 4]) -> Option<[i64; 4]> {
    let intersection = [
        media[0].max(crop[0]),
        media[1].max(crop[1]),
        media[2].min(crop[2]),
        media[3].min(crop[3]),
    ];
    (intersection[0] < intersection[2] && intersection[1] < intersection[3]).then_some(intersection)
}

fn rotation_degrees(object: &Object) -> Option<u16> {
    let value = object.as_i64().ok()?;
    (value % 90 == 0).then_some(value.rem_euclid(360) as u16)
}
