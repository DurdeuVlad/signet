//! Execute-path validation for pdf-sign (02.02): bind signing authorization
//! to a single canonical plan. Every check runs before any token access;
//! the module performs no signing, no writes and no network activity. The
//! terminal state after successful validation is an explicit unsupported
//! outcome because no live signing backend exists — never a fabricated
//! signature.

use std::path::Path;

use serde::Serialize;

use crate::pdf_parse::{PdfParseError, read_path};
use crate::pdf_preview::{DocumentPreviewError, preview_loaded};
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
    validate_and_load(plan_text, authorization, fixture, now_epoch).map(|(report, _)| report)
}

/// Validate exactly as [`validate_execution`] and also return the digest-bound
/// input bytes — the single read every check applied to. The signing
/// composition must consume THESE bytes: re-reading by path would reopen the
/// replace-between-reads hole the validation ordering exists to close.
pub fn validate_and_load(
    plan_text: &str,
    authorization: Option<&str>,
    fixture: Option<&Path>,
    now_epoch: u32,
) -> Result<(ExecutionReport, Vec<u8>), ExecuteError> {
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
    // Read the exact input bytes once: the digest binding, the encryption
    // and certification analysis and the geometry recheck must all apply to
    // the same bytes — re-reading by path would be a replace-between-reads
    // hole. Boundary open failures keep their own semantics, distinct from
    // a digest mismatch on bytes that were read.
    let bytes = read_path(Path::new(&plan.input_identity)).map_err(ExecuteError::Pdf)?;
    use sha2::Digest as _;
    let input_digest = format!("{:x}", sha2::Sha256::digest(&bytes));
    if input_digest != plan.input_sha256 {
        return Err(ExecuteError::InputChanged);
    }
    // Encrypted, malformed or structurally unsupported input fails closed.
    let (_, document) = crate::pdf_parse::parse_bytes(&bytes).map_err(ExecuteError::Pdf)?;
    // Certification (DocMDP) permissions or signature field locks
    // prohibiting change fail closed.
    if signing_prohibited(&document) || field_locks_prohibit(&document) {
        return Err(ExecuteError::DocumentLocked);
    }
    // The signing operation is an addition, never a modification: a plan
    // binding a field name that already exists would produce a duplicate /T
    // — per spec the same field — and modify what it claims to add.
    if let Some(name) = plan
        .parameters
        .iter()
        .find(|parameter| parameter.name == "field_name")
        .map(|parameter| parameter.value.as_str())
    {
        if existing_field_names(&document)
            .iter()
            .any(|existing| existing == name)
        {
            return Err(ExecuteError::DocumentLocked);
        }
    }
    recheck_geometry(&plan, &document, input_digest.clone())?;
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
    Ok((
        ExecutionReport {
            plan_sha256: digest,
            input_sha256: input_digest,
            certificate_sha256: plan.certificate_sha256,
            output_identity: plan.output_identity,
            validation: "passed",
            authorization: "supplied-bound-to-plan",
            signing: "not-attempted-backend-unsupported",
            token_accessed: false,
            output_written: false,
            network_accessed: false,
        },
        bytes,
    ))
}

/// Collect the `/T` names of all top-level acroform fields — the collision
/// surface for the addition-only discipline.
fn existing_field_names(document: &lopdf::Document) -> Vec<String> {
    let dereferenced = |object: &lopdf::Object| {
        document
            .dereference(object)
            .ok()
            .map(|(_, inner)| inner.clone())
    };
    let mut names = Vec::new();
    let Some(catalog) = document
        .trailer
        .get(b"Root")
        .ok()
        .and_then(&dereferenced)
        .and_then(|object| object.as_dict().ok().cloned())
    else {
        return names;
    };
    let Some(acroform) = catalog
        .get(b"AcroForm")
        .ok()
        .and_then(&dereferenced)
        .and_then(|object| object.as_dict().ok().cloned())
    else {
        return names;
    };
    let Ok(fields_ref) = acroform.get(b"Fields") else {
        return names;
    };
    let fields = dereferenced(fields_ref)
        .and_then(|object| object.as_array().ok().cloned())
        .unwrap_or_default();
    for field in fields {
        if let Some(field) = dereferenced(&field).and_then(|object| object.as_dict().ok().cloned())
        {
            let name_bytes = field
                .get(b"T")
                .ok()
                .and_then(&dereferenced)
                .and_then(|object| object.as_str().ok().map(|bytes| bytes.to_vec()));
            if let Some(name) =
                name_bytes.and_then(|bytes| std::str::from_utf8(&bytes).ok().map(str::to_owned))
            {
                names.push(name);
            }
        }
    }
    names
}

/// Signature field locks (PDF 32000-1 §12.7.5.5): a `/Lock` dictionary in any
/// signature field is analyzed against the one thing this build ever does —
/// ADDING a new, previously nonexistent invisible signature field.
///
/// `/Action /All` locks every field, so addition is prohibited. `/Include`
/// and `/Exclude` lock existing listed (or unlisted) fields; adding a new
/// field modifies none of them, so those locks do not prohibit the operation.
/// Anything present but unparseable is indeterminate and fails closed.
fn field_locks_prohibit(document: &lopdf::Document) -> bool {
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
        return false;
    };
    let Some(acroform) = catalog
        .get(b"AcroForm")
        .ok()
        .and_then(&dereferenced)
        .and_then(|object| object.as_dict().ok().cloned())
    else {
        return false;
    };
    let Ok(fields) = acroform.get(b"Fields") else {
        return false;
    };
    let Some(fields) = dereferenced(fields).and_then(|object| object.as_array().ok().cloned())
    else {
        return false;
    };
    for field in fields {
        let Some(field) = dereferenced(&field).and_then(|object| object.as_dict().ok().cloned())
        else {
            continue;
        };
        let Ok(lock) = field.get(b"Lock") else {
            continue;
        };
        // A lock dictionary is present: its action must be explicit and
        // parseable — anything else is indeterminate and fails closed.
        let prohibited = match dereferenced(lock).and_then(|object| object.as_dict().ok().cloned())
        {
            Some(lock) => match lock
                .get(b"Action")
                .ok()
                .and_then(&dereferenced)
                .and_then(|object| object.as_name().ok().map(|name| name.to_vec()))
            {
                Some(action) if action == b"All" => true,
                // Only the listed fields are locked; a brand-new field is
                // never listed, so adding it is legal.
                Some(action) if action == b"Include" => false,
                // Everything EXCEPT the listed fields is locked. The lock's
                // scope is defined against /Fields at any moment, not at
                // signing time: a newly added field is not in the exclusion
                // list, is therefore born locked, and filling its /V would
                // modify a locked field. Prohibited.
                Some(action) if action == b"Exclude" => true,
                _ => true,
            },
            None => true,
        };
        if prohibited {
            return true;
        }
    }
    false
}

/// The plan's parameter shape must be exactly one a preview could emit —
/// anything else is a plan the backend does not understand and rejects.
/// Visible-mode geometry is rechecked in full against the live crop box of
/// the digest-bound bytes: page existence, rectangle fit, declared page
/// count and declared page dimensions must all match reality.
fn recheck_geometry(
    plan: &CanonicalPlan,
    document: &lopdf::Document,
    input_digest: String,
) -> Result<(), ExecuteError> {
    // Strip the optional leading field_name binding, mirroring the shape
    // validation the preview's plan parser applies.
    let parameters = match plan.parameters.as_slice() {
        [field, rest @ ..] if field.name == "field_name" => rest,
        rest => rest,
    };
    match parameters {
        [mode] if mode.name == "mode" && mode.value == "invisible" => {}
        [mode, page, count, height, width, rect]
            if mode.name == "mode"
                && mode.value == "visible"
                && page.name == "page"
                && count.name == "page_count"
                && height.name == "page_height"
                && width.name == "page_width"
                && rect.name == "rect" =>
        {
            let page =
                crate::pdf_sign::parse_page(&page.value).ok_or(ExecuteError::GeometryMismatch)?;
            let preview = preview_loaded(document, input_digest, page, Some(&rect.value)).map_err(
                |error| match error {
                    DocumentPreviewError::Pdf(error) => ExecuteError::Pdf(error),
                    _ => ExecuteError::GeometryMismatch,
                },
            )?;
            let crop_width = preview.crop_box_millionths[2] - preview.crop_box_millionths[0];
            let crop_height = preview.crop_box_millionths[3] - preview.crop_box_millionths[1];
            let declared = crate::pdf_sign::parse_units(&width.value)
                .zip(crate::pdf_sign::parse_units(&height.value));
            let dimensions_match = declared
                == Some((crop_width.max(0) as u64, crop_height.max(0) as u64))
                && preview.page_count.to_string() == count.value;
            if !dimensions_match
                || preview.placement_rect_millionths.is_none()
                || geometry_unsupported(&preview)
            {
                return Err(ExecuteError::GeometryMismatch);
            }
        }
        // Unknown mode values, missing fields and extra parameters all
        // produce a shape execute does not understand: reject.
        _ => return Err(ExecuteError::GeometryMismatch),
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
fn signing_prohibited(document: &lopdf::Document) -> bool {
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
        return false;
    };
    let Some(permissions) = catalog
        .get(b"Perms")
        .ok()
        .and_then(&dereferenced)
        .and_then(|object| object.as_dict().ok().cloned())
    else {
        return false;
    };
    if !permissions.has(b"DocMDP") {
        return false;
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
        return true;
    };
    let Some(references) = signature
        .get(b"Reference")
        .ok()
        .and_then(&dereferenced)
        .and_then(|object| object.as_array().ok().cloned())
    else {
        return true;
    };
    // Every DocMDP reference is analyzed: any prohibition or indeterminate
    // permission locks the document immediately; signing is permitted only
    // when every analyzable reference allows it (P=2 or P=3) and at least
    // one was analyzable.
    let mut any_permissive = false;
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
        match permission {
            Some(2) | Some(3) => any_permissive = true,
            _ => return true,
        }
    }
    // No permissive analyzable reference — including no DocMDP-method
    // reference at all — is indeterminate and fails closed.
    !any_permissive
}
