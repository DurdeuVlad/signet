//! Shared envelope construction for pdf inspect, verify and sign operations.
//!
//! The CLI and the MCP adapter must produce identical semantic results for
//! identical inputs, so both compose envelopes through these builders rather
//! than reimplementing the mapping. Exit-code and stream decisions stay with
//! the CLI; frame decisions stay with the MCP adapter.

use std::path::Path;

use crate::file_hash::MAX_INPUT_BYTES;
use crate::local_boundary::{BoundaryError, ErrorClass};
use crate::pdf_parse::{PdfParseError, inspect_path as inspect_pdf_file};
use crate::result::{ErrorKind, PdfInspectData, ResultData, ResultEnvelope, SemanticError};

pub const PDF_PARSE_WARNINGS: &[&str] = &[
    "physical-locality-and-os-network-unverified",
    "pdf-structure-only-not-validation",
    "signature-validation-and-trust-not-performed",
];
pub const PDF_VERIFY_WARNINGS: &[&str] = &["integrity-not-authorization-or-legal-validity"];

pub fn boundary_error(error: BoundaryError) -> SemanticError {
    let (kind, message) = match error.class {
        ErrorClass::Invalid => (ErrorKind::InvalidInput, "Invalid input path."),
        ErrorClass::Blocked => (ErrorKind::OperationBlocked, "Path blocked."),
        ErrorClass::Unsupported => (ErrorKind::OperationalFailure, "Inspection unsupported."),
    };
    SemanticError::new(kind, error.reason, message)
}

pub fn pdf_error(error: PdfParseError) -> SemanticError {
    use PdfParseError::*;
    let (kind, message) = match error {
        Open(error) => return boundary_error(error),
        Encrypted => (
            ErrorKind::OperationBlocked,
            "Encrypted PDFs are unsupported; no document content is returned.",
        ),
        InputTooLarge | DecodeLimitExceeded | ParserLimitExceeded | Unsupported | Malformed => (
            ErrorKind::InvalidInput,
            "PDF input is invalid or unsupported.",
        ),
        _ => (ErrorKind::IoFailure, "PDF input reading failed."),
    };
    SemanticError::new(kind, error.reason(), message)
}

/// Build the exact pdf-inspect envelope the CLI emits for the same input.
pub fn pdf_inspect_envelope(path: &Path) -> ResultEnvelope {
    match inspect_pdf_file(path) {
        Err(error) => ResultEnvelope::failure("pdf-inspect", pdf_error(error)),
        Ok(inspection) => {
            let (pdf_state, signature_state, signature_fields, error) = match inspection.parse {
                Ok(report) => (
                    "parseable",
                    report.signature_state,
                    Some(report.signature_fields),
                    None,
                ),
                Err(error) => (
                    match &error {
                        PdfParseError::Encrypted => "encrypted",
                        PdfParseError::Malformed => "malformed",
                        _ => "unsupported",
                    },
                    "not-established",
                    None,
                    Some(pdf_error(error)),
                ),
            };
            let data = ResultData::PdfInspect(Box::new(PdfInspectData {
                sha256: inspection.sha256,
                byte_length: inspection.byte_length,
                limit_bytes: MAX_INPUT_BYTES,
                pdf_state,
                signature_state,
                signature_fields,
            }));
            match error {
                Some(error) => ResultEnvelope::failure_with_data(
                    "pdf-inspect",
                    data,
                    PDF_PARSE_WARNINGS,
                    error,
                ),
                None => ResultEnvelope::success("pdf-inspect", data, PDF_PARSE_WARNINGS),
            }
        }
    }
}

/// Maximum size of one evidence file (certificate, CRL or OCSP response).
/// Evidence is small in practice; the cap prevents unbounded reads of
/// attacker-selected files through remote-facing interfaces.
pub const MAX_EVIDENCE_BYTES: u64 = 1_048_576;

/// Read one evidence file through the local filesystem boundary with a size
/// cap. Boundary failures (relative paths, reparse points, device/UNC/cloud
/// paths) and oversized or unreadable files are indistinguishable absent.
fn read_bounded_evidence(path: &Path) -> Option<Vec<u8>> {
    use std::io::Read;
    let file = crate::local_boundary::open_read_only(path).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_EVIDENCE_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() as u64 <= MAX_EVIDENCE_BYTES).then_some(bytes)
}

/// Caller-supplied evidence inputs decoded and ready for verification.
pub struct EvidenceInputs {
    pub anchors: Vec<Vec<u8>>,
    pub crls: Vec<Vec<u8>>,
    pub ocsps: Vec<Vec<u8>>,
}

/// Load evidence files with the CLI's established semantics: inputs that are
/// unreadable, out-of-boundary, oversized or malformed are silently skipped,
/// so a missing helper file degrades the verdict to indeterminate rather
/// than failing the operation. Both the CLI and the MCP adapter load through
/// this function, keeping evidence semantics structurally identical.
pub fn load_evidence(
    anchor_paths: &[std::path::PathBuf],
    crl_paths: &[std::path::PathBuf],
    ocsp_paths: &[std::path::PathBuf],
) -> EvidenceInputs {
    let der_shaped = |bytes: &[u8]| bytes.first() == Some(&0x30) && bytes.len() > 8;
    EvidenceInputs {
        anchors: anchor_paths
            .iter()
            .filter_map(|path| read_bounded_evidence(path))
            .filter_map(|bytes| crate::certchain::decode_anchor(&bytes))
            .collect(),
        crls: crl_paths
            .iter()
            .filter_map(|path| read_bounded_evidence(path))
            .filter(|bytes| der_shaped(bytes))
            .collect(),
        ocsps: ocsp_paths
            .iter()
            .filter_map(|path| read_bounded_evidence(path))
            .filter(|bytes| der_shaped(bytes))
            .collect(),
    }
}

/// Build the exact pdf-verify-integrity envelope the CLI emits. Evidence
/// inputs are caller-supplied DER blobs already decoded by the adapter; when
/// `online` is set the production fetcher performs bounded retrieval under
/// the network policy with a deny-all exception hook.
pub fn pdf_verify_envelope(
    path: &Path,
    anchors: &[Vec<u8>],
    crls: &[Vec<u8>],
    ocsps: &[Vec<u8>],
    online: bool,
) -> ResultEnvelope {
    let deny_all = |_: &std::net::SocketAddr| false;
    let limits = crate::netfetch::FetchLimits::default();
    let fetcher = |url: &str| crate::netfetch::fetch_http(url, &deny_all, &limits);
    match if online {
        crate::pdf_verify::verify_path_with_fetcher(path, anchors, crls, ocsps, Some(&fetcher))
    } else {
        crate::pdf_verify::verify_path(path, anchors, crls, ocsps)
    } {
        Err(error) => ResultEnvelope::failure("pdf-verify-integrity", pdf_error(error)),
        Ok(report) => {
            let integrity = report.document_integrity;
            let data = ResultData::PdfVerify(Box::new(report));
            if integrity == "valid" {
                ResultEnvelope::success("pdf-verify-integrity", data, PDF_VERIFY_WARNINGS)
            } else {
                let error = if integrity == "indeterminate" {
                    SemanticError::new(
                        ErrorKind::IndeterminateTrust,
                        "pdf-integrity-indeterminate",
                        "PDF signature integrity is indeterminate.",
                    )
                } else {
                    SemanticError::canonical(ErrorKind::InvalidSignature)
                };
                ResultEnvelope::failure_with_data(
                    "pdf-verify-integrity",
                    data,
                    PDF_VERIFY_WARNINGS,
                    error,
                )
            }
        }
    }
}

pub const PDF_SIGN_PREVIEW_WARNINGS: &[&str] = &[
    "preview-not-a-signature-or-authorization",
    "source-certificate-and-token-not-accessed",
    "declared-page-geometry-not-pdf-verified",
    "rotation-cropbox-and-userunit-not-evaluated",
];

/// Build the exact pdf-sign preview envelope the CLI emits: same service,
/// same warnings, same error mapping.
pub fn pdf_sign_preview_envelope(
    path: &Path,
    output: &str,
    certificate: &str,
    page: Option<u32>,
    rect: Option<&str>,
    expires_at_epoch: u32,
) -> ResultEnvelope {
    use crate::pdf_sign::preview_signing;
    match preview_signing(path, output, certificate, page, rect, expires_at_epoch) {
        Ok(preview) => ResultEnvelope::success(
            "pdf-sign-preview",
            ResultData::DocumentSignPreview(Box::new(preview)),
            PDF_SIGN_PREVIEW_WARNINGS,
        ),
        Err(error) => ResultEnvelope::failure("pdf-sign-preview", sign_preview_error(error)),
    }
}

fn sign_preview_error(error: crate::pdf_sign::SignPreviewError) -> SemanticError {
    use crate::pdf_sign::SignPreviewError::*;
    if let Pdf(error) = error {
        return pdf_error(error);
    }
    let (kind, message) = match error {
        InvalidCertificate => (
            ErrorKind::InvalidInput,
            "Certificate fingerprint is invalid.",
        ),
        InvalidPlacement | InvalidPage | GeometryUnsupported | MissingPlacement
        | UnexpectedPlacement => (
            ErrorKind::InvalidInput,
            "Signature placement is invalid or unsupported.",
        ),
        _ => (ErrorKind::OperationBlocked, "PDF signing preview failed."),
    };
    SemanticError::new(kind, error.reason(), message)
}

/// Build the exact pdf-sign execute envelope the CLI emits: full
/// validation, then the honest signing-unsupported terminal state until
/// a backend exists. Never a fabricated signature.
pub fn pdf_sign_execute_envelope(
    plan_text: &str,
    authorization: Option<&str>,
    fixture: Option<&Path>,
    now_epoch: u32,
) -> ResultEnvelope {
    use crate::sign_execute::validate_execution;
    match validate_execution(plan_text, authorization, fixture, now_epoch) {
        Ok(_report) => ResultEnvelope::failure(
            "pdf-sign-execute",
            SemanticError::new(
                ErrorKind::OperationalFailure,
                crate::sign_execute::ExecuteError::SigningUnsupported.reason(),
                "Live signing is unsupported in this environment.",
            ),
        ),
        Err(error) => ResultEnvelope::failure("pdf-sign-execute", execute_error(error)),
    }
}

fn execute_error(error: crate::sign_execute::ExecuteError) -> SemanticError {
    use crate::sign_execute::ExecuteError::*;
    if let Pdf(inner) = error {
        return pdf_error(inner);
    }
    let kind = match error {
        Plan(_) | UnsupportedOperation => ErrorKind::InvalidInput,
        MissingAuthorization | AuthorizationMismatch | CertificateUnresolved => {
            ErrorKind::MissingToken
        }
        _ => ErrorKind::OperationBlocked,
    };
    SemanticError::new(kind, error.reason(), "PDF signing execution failed.")
}
