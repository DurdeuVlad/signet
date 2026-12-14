//! Execute-path validation for pdf-sign (02.02): bind signing authorization
//! to a single canonical plan. Every check runs before any token access;
//! the module performs no signing, no writes and no network activity. The
//! terminal state after successful validation is an explicit unsupported
//! outcome because no live signing backend exists — never a fabricated
//! signature.

use std::path::Path;

use serde::Serialize;

use crate::pdf_parse::{PdfParseError, inspect_path, load_document};
use crate::pdf_preview::{DocumentPreviewError, preview_document};
use crate::plan::{CanonicalPlan, PlanError, is_sha256_hex};
use crate::token::select_fixture;

pub const MAX_AUTHORIZATION_CHARS: usize = 64;

#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct ExecutionReport {
    pub plan_sha256: String,
    pub input_sha256: String,
    pub certificate_sha256: String,
    pub output_identity: String,
    pub validation: &'static str,
    pub authorization: &'static str,
    pub signing: &'static str,
    pub token_accessed: bool,
    pub output_written: bool,
    pub network_accessed: bool,
}

#[derive(Debug)]
pub enum ExecuteError {
    Plan(PlanError),
    UnsupportedOperation,
    MissingAuthorization,
    AuthorizationMismatch,
    PlanExpired,
    InputChanged,
    Pdf(PdfParseError),
    DocumentLocked,
    GeometryMismatch,
    OutputConflict,
    CertificateUnresolved,
    SigningUnsupported,
}

impl ExecuteError {
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Plan(error) => error.reason(),
            Self::UnsupportedOperation => "unsupported-plan-operation",
            Self::MissingAuthorization => "signing-authorization-missing",
            Self::AuthorizationMismatch => "signing-authorization-mismatch",
            Self::PlanExpired => "plan-expired",
            Self::InputChanged => "plan-input-digest-mismatch",
            Self::Pdf(error) => error.reason(),
            Self::DocumentLocked => "pdf-document-permissions-prohibit-signing",
            Self::GeometryMismatch => "plan-geometry-mismatch",
            Self::OutputConflict => "plan-output-conflict",
            Self::CertificateUnresolved => "plan-certificate-unresolved",
            Self::SigningUnsupported => "live-signing-unsupported",
        }
    }
}

/// Plan file read failures: boundary open failures keep their boundary
/// semantics; oversized or non-UTF-8 content is invalid input.
#[derive(Debug)]
pub enum PlanFileError {
    Open(crate::local_boundary::BoundaryError),
    TooLarge,
    InvalidText,
}

/// Read a plan file through the filesystem boundary, capped at the plan
/// schema size.
pub fn read_plan_file(path: &std::path::Path) -> Result<String, PlanFileError> {
    use std::io::Read;
    let file = crate::local_boundary::open_read_only(path).map_err(PlanFileError::Open)?;
    let mut bytes = Vec::new();
    file.take((crate::plan::MAX_PLAN_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| PlanFileError::InvalidText)?;
    if bytes.len() > crate::plan::MAX_PLAN_BYTES {
        return Err(PlanFileError::TooLarge);
    }
    String::from_utf8(bytes).map_err(|_| PlanFileError::InvalidText)
}

/// Validate a canonical signing plan against live state. `authorization` is
/// the caller-supplied plan digest proving the user inspected and authorizes
/// exactly this plan; it is independent of the plan file itself. Every
/// rejection happens before any token access. When `fixture` is supplied the
/// certificate binding is rechecked through fixture-backed selection; without
/// it the certificate cannot be rechecked and validation fails closed.
pub fn validate_execution(
    plan_text: &str,
    authorization: Option<&str>,
    fixture: Option<&Path>,
    now_epoch: u32,
) -> Result<ExecutionReport, ExecuteError> {
    let (canonical, digest) =
        CanonicalPlan::validate_text(plan_text, None).map_err(ExecuteError::Plan)?;
    let plan: CanonicalPlan =
        serde_json::from_str(&canonical).map_err(|_| ExecuteError::Plan(PlanError::Invalid))?;
    if plan.operation != "pdf-sign" {
        return Err(ExecuteError::UnsupportedOperation);
    }
    // Missing authorization is rejected independently of the plan hash.
    let authorization = authorization.ok_or(ExecuteError::MissingAuthorization)?;
    if authorization.len() > MAX_AUTHORIZATION_CHARS
        || !is_sha256_hex(authorization)
        || authorization != digest
    {
        return Err(ExecuteError::AuthorizationMismatch);
    }
    if now_epoch >= plan.expires_at_epoch {
        return Err(ExecuteError::PlanExpired);
    }
    // Re-read and re-hash the exact input bytes; any drift is rejection.
    let inspection =
        inspect_path(Path::new(&plan.input_identity)).map_err(|error| match error {
            PdfParseError::Open(_) => ExecuteError::InputChanged,
            other => ExecuteError::Pdf(other),
        })?;
    if inspection.sha256 != plan.input_sha256 {
        return Err(ExecuteError::InputChanged);
    }
    // Encrypted, malformed or structurally unsupported input fails closed.
    inspection.parse.map_err(ExecuteError::Pdf)?;
    // Certification (DocMDP) permissions prohibiting change fail closed.
    if signing_prohibited(Path::new(&plan.input_identity))? {
        return Err(ExecuteError::DocumentLocked);
    }
    recheck_geometry(&plan, Path::new(&plan.input_identity))?;
    // No overwrite: the destination must still be absent and boundary-valid.
    let output = Path::new(&plan.output_identity);
    if crate::local_boundary::open_read_only(output).is_ok() {
        return Err(ExecuteError::OutputConflict);
    }
    // Recheck token/certificate binding: exactly one unambiguous pair with a
    // present key association, never a silent first choice.
    let fixture = fixture.ok_or(ExecuteError::CertificateUnresolved)?;
    let selection = select_fixture(fixture, &plan.certificate_sha256, None)
        .map_err(|_| ExecuteError::CertificateUnresolved)?;
    if selection.certificate_fingerprint != plan.certificate_sha256 {
        return Err(ExecuteError::CertificateUnresolved);
    }
    Ok(ExecutionReport {
        plan_sha256: digest,
        input_sha256: inspection.sha256,
        certificate_sha256: plan.certificate_sha256,
        output_identity: plan.output_identity,
        validation: "passed",
        authorization: "supplied-bound-to-plan",
        signing: "not-attempted-backend-unsupported",
        token_accessed: false,
        output_written: false,
        network_accessed: false,
    })
}

/// Visible-mode geometry must still satisfy the real crop box of the live
/// document — a plan carries declared dimensions, but the digest binding only
/// covers the bytes, not the correctness of the declared geometry.
fn recheck_geometry(plan: &CanonicalPlan, input: &Path) -> Result<(), ExecuteError> {
    let visible = plan
        .parameters
        .iter()
        .any(|parameter| parameter.name == "mode" && parameter.value == "visible");
    if !visible {
        return Ok(());
    }
    let value = |name: &str| {
        plan.parameters
            .iter()
            .find(|parameter| parameter.name == name)
            .map(|parameter| parameter.value.as_str())
    };
    let (Some(page), Some(rect), Some(count)) = (value("page"), value("rect"), value("page_count"))
    else {
        return Err(ExecuteError::GeometryMismatch);
    };
    let page = crate::pdf_sign::parse_page(page).ok_or(ExecuteError::GeometryMismatch)?;
    let preview = preview_document(input, page, Some(rect)).map_err(|error| match error {
        DocumentPreviewError::Pdf(error) => ExecuteError::Pdf(error),
        _ => ExecuteError::GeometryMismatch,
    })?;
    if preview.page_count.to_string() != count
        || preview.placement_rect_millionths.is_none()
        || geometry_unsupported(&preview)
    {
        return Err(ExecuteError::GeometryMismatch);
    }
    Ok(())
}

fn geometry_unsupported(preview: &crate::pdf_preview::DocumentPreview) -> bool {
    use crate::pdf_sign::{MAX_PREVIEW_PAGES, MAX_USER_SPACE_UNITS, UNIT_SCALE};
    let width = preview.crop_box_millionths[2] - preview.crop_box_millionths[0];
    let height = preview.crop_box_millionths[3] - preview.crop_box_millionths[1];
    width > (MAX_USER_SPACE_UNITS * UNIT_SCALE) as i64
        || height > (MAX_USER_SPACE_UNITS * UNIT_SCALE) as i64
        || preview.page_count > MAX_PREVIEW_PAGES
}

/// Conservative certification analysis: a DocMDP entry whose permissions are
/// indeterminate or prohibit any change (P=1) locks the document against
/// signing; explicit form-fill-and-sign permissions (P=2, P=3) are permitted.
fn signing_prohibited(input: &Path) -> Result<bool, ExecuteError> {
    let (_, document) = load_document(input).map_err(ExecuteError::Pdf)?;
    let dereferenced = |object: &lopdf::Object| {
        document
            .dereference(object)
            .ok()
            .map(|(_, inner)| inner.clone())
    };
    let Some(catalog) = document
        .trailer
        .get(b"Root")
        .ok()
        .and_then(&dereferenced)
        .and_then(|object| object.as_dict().ok().cloned())
    else {
        return Ok(false);
    };
    let Some(permissions) = catalog
        .get(b"Perms")
        .ok()
        .and_then(&dereferenced)
        .and_then(|object| object.as_dict().ok().cloned())
    else {
        return Ok(false);
    };
    if !permissions.has(b"DocMDP") {
        return Ok(false);
    }
    // A DocMDP entry is present: extract the transform permission. Anything
    // short of an explicit, parseable permission is indeterminate and fails
    // closed, per the read-only policy rule for certification permissions.
    let Some(signature) = permissions
        .get(b"DocMDP")
        .ok()
        .and_then(&dereferenced)
        .and_then(|object| object.as_dict().ok().cloned())
    else {
        return Ok(true);
    };
    let Some(references) = signature
        .get(b"Reference")
        .ok()
        .and_then(&dereferenced)
        .and_then(|object| object.as_array().ok().cloned())
    else {
        return Ok(true);
    };
    for reference in references {
        let Some(reference) =
            dereferenced(&reference).and_then(|object| object.as_dict().ok().cloned())
        else {
            continue;
        };
        let method = reference
            .get(b"TransformMethod")
            .ok()
            .and_then(&dereferenced)
            .and_then(|object| object.as_name().ok().map(|name| name.to_vec()));
        if method.as_deref() != Some(b"DocMDP".as_slice()) {
            continue;
        }
        let permission = reference
            .get(b"TransformParams")
            .ok()
            .and_then(&dereferenced)
            .and_then(|object| object.as_dict().ok().cloned())
            .and_then(|parameters| parameters.get(b"P").ok().cloned())
            .and_then(|object| dereferenced(&object))
            .and_then(|object| object.as_i64().ok());
        return Ok(match permission {
            // P=1 prohibits any change; P=2/P=3 permit signing.
            Some(2) | Some(3) => false,
            _ => true,
        });
    }
    // DocMDP declared but no analyzable transform reference: indeterminate.
    Ok(true)
}
