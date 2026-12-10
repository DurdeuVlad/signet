use serde::Serialize;

use crate::plan::{CanonicalPlan, PlanError};

pub const MAX_PREVIEW_PAGES: u32 = 1024;
pub const MAX_USER_SPACE_UNITS: u64 = 1_000_000;
pub(crate) const UNIT_SCALE: u64 = 1_000_000;
const MAX_NUMERIC_CHARS: usize = 32;
pub(crate) const COORDINATE_SPACE: &str = "unrotated-crop-box-lower-left-x-right-y-up";
const UNIT: &str = "pdf-user-space-1-72-inch-before-userunit";
const ROTATION_TRANSFORM: &str = "not-evaluated";

#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct PlacementPreview {
    pub page: u32,
    pub declared_page_count: u32,
    pub rect_millionths: [u64; 4],
    pub coordinate_space: &'static str,
    pub unit: &'static str,
    pub rotation_transform: &'static str,
}

#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct PdfSignPreview {
    pub input_sha256: String,
    pub output_identity: String,
    pub certificate_sha256: String,
    pub placement: Option<PlacementPreview>,
    pub validation: &'static str,
    pub plan_executable: bool,
    pub preview_not_signed: bool,
    pub preview_file_read: bool,
    pub preview_token_access: bool,
    pub preview_network_access: bool,
    pub preview_persistent_write: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PdfSignPreviewError {
    Plan(PlanError),
    UnsupportedOperation,
    InvalidPlacement,
}

impl PdfSignPreviewError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::Plan(error) => error.reason(),
            Self::UnsupportedOperation => "unsupported-plan-operation",
            Self::InvalidPlacement => "invalid-signature-placement",
        }
    }
}

pub fn preview_plan(text: &str) -> Result<PdfSignPreview, PdfSignPreviewError> {
    let (canonical, _) =
        CanonicalPlan::validate_text(text, None).map_err(PdfSignPreviewError::Plan)?;
    let plan: CanonicalPlan = serde_json::from_str(&canonical)
        .map_err(|_| PdfSignPreviewError::Plan(PlanError::Invalid))?;
    if plan.operation != "pdf-sign" {
        return Err(PdfSignPreviewError::UnsupportedOperation);
    }
    let placement = placement(&plan)?;
    Ok(PdfSignPreview {
        input_sha256: plan.input_sha256,
        output_identity: plan.output_identity,
        certificate_sha256: plan.certificate_sha256,
        placement,
        validation: "plan-metadata-only",
        plan_executable: false,
        preview_not_signed: true,
        preview_file_read: false,
        preview_token_access: false,
        preview_network_access: false,
        preview_persistent_write: false,
    })
}

fn placement(plan: &CanonicalPlan) -> Result<Option<PlacementPreview>, PdfSignPreviewError> {
    match plan.parameters.as_slice() {
        [mode] if mode.name == "mode" && mode.value == "invisible" => Ok(None),
        [mode, page, count, height, width, rect]
            if mode.name == "mode"
                && mode.value == "visible"
                && page.name == "page"
                && count.name == "page_count"
                && height.name == "page_height"
                && width.name == "page_width"
                && rect.name == "rect" =>
        {
            visible_placement(
                &page.value,
                &count.value,
                &height.value,
                &width.value,
                &rect.value,
            )
            .map(Some)
        }
        _ => Err(PdfSignPreviewError::InvalidPlacement),
    }
}

fn visible_placement(
    page_text: &str,
    count_text: &str,
    height_text: &str,
    width_text: &str,
    rect_text: &str,
) -> Result<PlacementPreview, PdfSignPreviewError> {
    let invalid = || PdfSignPreviewError::InvalidPlacement;
    let page = parse_page(page_text).ok_or_else(invalid)?;
    let page_count = parse_page(count_text).ok_or_else(invalid)?;
    if page > page_count {
        return Err(PdfSignPreviewError::InvalidPlacement);
    }
    let page_width = parse_units(width_text).ok_or_else(invalid)?;
    let page_height = parse_units(height_text).ok_or_else(invalid)?;
    let rect = rect_within(rect_text, page_width, page_height).ok_or_else(invalid)?;
    Ok(PlacementPreview {
        page,
        declared_page_count: page_count,
        rect_millionths: rect,
        coordinate_space: COORDINATE_SPACE,
        unit: UNIT,
        rotation_transform: ROTATION_TRANSFORM,
    })
}

pub(crate) fn rect_within(text: &str, page_width: u64, page_height: u64) -> Option<[u64; 4]> {
    if page_width == 0 || page_height == 0 {
        return None;
    }
    let mut parts = text.split(',');
    let mut rect = [0u64; 4];
    for value in &mut rect {
        *value = parse_units(parts.next()?)?;
    }
    if parts.next().is_some() {
        return None;
    }
    let [x, y, width, height] = rect;
    if width == 0 || height == 0 || x + width > page_width || y + height > page_height {
        return None;
    }
    Some(rect)
}

pub fn parse_page(text: &str) -> Option<u32> {
    if text.is_empty() || text.len() > 4 || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let value = text.parse::<u32>().ok()?;
    (1..=MAX_PREVIEW_PAGES).contains(&value).then_some(value)
}

fn parse_units(text: &str) -> Option<u64> {
    if text.is_empty() || text.len() > MAX_NUMERIC_CHARS {
        return None;
    }
    let dotted = text.contains('.');
    let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
    if whole.is_empty()
        || !whole.bytes().all(|byte| byte.is_ascii_digit())
        || (dotted && (fraction.is_empty() || fraction.len() > 6))
        || !fraction.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let whole = whole.parse::<u64>().ok()?;
    let fraction_value = if fraction.is_empty() {
        0
    } else {
        fraction.parse::<u64>().ok()? * 10u64.pow(6 - fraction.len() as u32)
    };
    let units = whole.checked_mul(UNIT_SCALE)?.checked_add(fraction_value)?;
    (units <= MAX_USER_SPACE_UNITS * UNIT_SCALE).then_some(units)
}
