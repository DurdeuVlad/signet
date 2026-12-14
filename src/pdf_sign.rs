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
    // field_name is optional metadata binding the chosen field; strip it
    // before the structural geometry match.
    let parameters = match plan.parameters.as_slice() {
        [field, rest @ ..] if field.name == "field_name" => rest,
        rest => rest,
    };
    match parameters {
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

pub(crate) fn parse_units(text: &str) -> Option<u64> {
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
// ---------------------------------------------------------------------------
// Document-inspecting preview (issue 02.01)
// ---------------------------------------------------------------------------

use std::path::Path;

use crate::pdf_parse::{PdfParseError, inspect_path};
use crate::pdf_preview::{DocumentPreviewError, preview_document};
use crate::plan::is_sha256_hex;

/// Input-independent facts the preview establishes by inspecting the actual
/// source document, plus the canonical unsigned plan binding them. The
/// preview performs no token, network or write activity; the only file read
/// is the explicitly supplied input path (plus the read-only output
/// collision probe, both inside the local filesystem boundary).
#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct DocumentSignPreview {
    pub input_sha256: String,
    pub input_bytes: u64,
    pub existing_signatures: u32,
    pub field_name: String,
    pub certificate_sha256: String,
    pub output_identity: String,
    pub output_collision: &'static str,
    pub placement: Option<PlacementPreview>,
    pub plan_canonical_json: String,
    pub plan_sha256: String,
    pub validation: &'static str,
    pub plan_executable: bool,
    pub preview_not_signed: bool,
    pub certificate_resolved: bool,
    pub preview_token_access: bool,
    pub preview_network_access: bool,
    pub preview_persistent_write: bool,
}

#[derive(Debug)]
pub enum SignPreviewError {
    Pdf(PdfParseError),
    InvalidCertificate,
    InvalidPlacement,
    InvalidPage,
    GeometryUnsupported,
    MissingPlacement,
    UnexpectedPlacement,
}

impl SignPreviewError {
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Pdf(error) => error.reason(),
            Self::InvalidCertificate => "invalid-certificate-fingerprint",
            Self::InvalidPlacement => "invalid-signature-placement",
            Self::InvalidPage => "invalid-preview-page",
            Self::GeometryUnsupported => "pdf-page-geometry-unsupported",
            Self::MissingPlacement => "visible-mode-requires-page-and-rect",
            Self::UnexpectedPlacement => "invisible-mode-rejects-geometry",
        }
    }
}

fn pdf_kind(error: PdfParseError) -> SignPreviewError {
    SignPreviewError::Pdf(error)
}

/// Inspect the actual input document and produce the canonical unsigned
/// plan. `page`/`rect` must both be present (visible mode) or both absent
/// (invisible mode); geometry is validated against the real crop box of the
/// target page, not caller-declared dimensions.
pub fn preview_signing(
    input: &Path,
    output_identity: &str,
    certificate_sha256: &str,
    page: Option<u32>,
    rect: Option<&str>,
    expires_at_epoch: u32,
) -> Result<DocumentSignPreview, SignPreviewError> {
    if !is_sha256_hex(certificate_sha256) {
        return Err(SignPreviewError::InvalidCertificate);
    }
    if page.is_some() != rect.is_some() {
        return Err(if page.is_some() {
            SignPreviewError::MissingPlacement
        } else {
            SignPreviewError::UnexpectedPlacement
        });
    }
    let inspection = inspect_path(input).map_err(pdf_kind)?;
    // Fail closed: encrypted, malformed or structurally unsupported input
    // never produces a plan.
    let report = inspection.parse.map_err(pdf_kind)?;
    let names: Vec<String> = report
        .signature_fields
        .iter()
        .filter_map(|field| field.name.clone())
        .collect();
    let field_name = default_field_name(&names);
    let visible = page.is_some();
    let mut parameters = vec![
        param("field_name", &field_name),
        param("mode", if visible { "visible" } else { "invisible" }),
    ];
    let placement = if visible {
        let page = page.unwrap();
        let rect = rect.unwrap();
        let preview = preview_document(input, page, Some(rect)).map_err(|error| match error {
            DocumentPreviewError::Pdf(error) => pdf_kind(error),
            DocumentPreviewError::InvalidPage => SignPreviewError::InvalidPage,
            DocumentPreviewError::GeometryUnsupported => SignPreviewError::GeometryUnsupported,
            DocumentPreviewError::InvalidPlacement => SignPreviewError::InvalidPlacement,
        })?;
        let rect_units = preview.placement_rect_millionths.unwrap();
        // Emitted geometry must satisfy the plan parameter domain: crop
        // spans beyond MAX_USER_SPACE_UNITS or page counts beyond
        // MAX_PREVIEW_PAGES would produce a plan its own schema rejects.
        let width = preview.crop_box_millionths[2] - preview.crop_box_millionths[0];
        let height = preview.crop_box_millionths[3] - preview.crop_box_millionths[1];
        if width > (MAX_USER_SPACE_UNITS * UNIT_SCALE) as i64
            || height > (MAX_USER_SPACE_UNITS * UNIT_SCALE) as i64
            || preview.page_count > MAX_PREVIEW_PAGES
        {
            return Err(SignPreviewError::GeometryUnsupported);
        }
        parameters.push(param("page", &page.to_string()));
        parameters.push(param("page_count", &preview.page_count.to_string()));
        parameters.push(param(
            "page_height",
            &units_text(preview.crop_box_millionths[3] - preview.crop_box_millionths[1]),
        ));
        parameters.push(param(
            "page_width",
            &units_text(preview.crop_box_millionths[2] - preview.crop_box_millionths[0]),
        ));
        parameters.push(param("rect", rect));
        Some(PlacementPreview {
            page,
            declared_page_count: preview.page_count,
            rect_millionths: rect_units,
            coordinate_space: COORDINATE_SPACE,
            unit: UNIT,
            rotation_transform: ROTATION_TRANSFORM,
        })
    } else {
        None
    };
    let output_collision = match crate::local_boundary::open_read_only(Path::new(output_identity)) {
        Ok(_) => "exists",
        Err(_) => "absent-or-unreadable",
    };
    let plan = CanonicalPlan {
        certificate_sha256: certificate_sha256.to_string(),
        expected_side_effects: vec![
            "audit-record".into(),
            "read-input".into(),
            "token-use".into(),
            "write-output".into(),
        ],
        expires_at_epoch,
        input_identity: input.to_string_lossy().into_owned(),
        input_sha256: inspection.sha256.clone(),
        operation: "pdf-sign".into(),
        output_identity: output_identity.to_string(),
        parameters,
        policy_network: "offline".into(),
        policy_trust: "unverified".into(),
        schema_version: crate::plan::PLAN_SCHEMA_VERSION.into(),
    };
    // Serialize through validation so the emitted text is exactly the
    // canonical form execute will revalidate.
    let text = serde_json::to_string(&plan).map_err(|_| SignPreviewError::InvalidPlacement)?;
    let (canonical, digest) = CanonicalPlan::validate_text(&text, None)
        .map_err(|_| SignPreviewError::InvalidPlacement)?;
    Ok(DocumentSignPreview {
        input_sha256: inspection.sha256,
        input_bytes: inspection.byte_length,
        existing_signatures: report
            .signature_fields
            .iter()
            .filter(|field| field.filled)
            .count() as u32,
        field_name,
        certificate_sha256: certificate_sha256.to_string(),
        output_identity: output_identity.to_string(),
        output_collision,
        placement,
        plan_canonical_json: canonical,
        plan_sha256: digest,
        validation: "document-inspected-plan-metadata",
        plan_executable: false,
        preview_not_signed: true,
        certificate_resolved: false,
        preview_token_access: false,
        preview_network_access: false,
        preview_persistent_write: false,
    })
}

fn param(name: &str, value: &str) -> crate::plan::Parameter {
    crate::plan::Parameter {
        name: name.into(),
        value: value.into(),
    }
}

/// Lowest positive N whose SignetSignature-N field name is unused, per the
/// spec's default field-naming rule.
pub fn default_field_name(existing: &[String]) -> String {
    for index in 1u32.. {
        let candidate = format!("SignetSignature-{index}");
        if !existing.iter().any(|name| name == &candidate) {
            return candidate;
        }
    }
    unreachable!()
}

/// Render millionths as the canonical decimal unit text the plan parameter
/// schema accepts (up to 6 fraction digits, trailing zeros trimmed).
fn units_text(millionths: i64) -> String {
    let millionths = millionths.max(0) as u64;
    let whole = millionths / UNIT_SCALE;
    let fraction = millionths % UNIT_SCALE;
    if fraction == 0 {
        return whole.to_string();
    }
    let mut digits = format!("{fraction:06}");
    while digits.ends_with('0') {
        digits.pop();
    }
    format!("{whole}.{digits}")
}
