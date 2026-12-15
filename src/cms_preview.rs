//! CMS operation preview service (slice 04.01 eye contract).
//!
//! Pure offline inspection and plan validation: the service never signs,
//! never extracts, never reads credentials, never touches the network
//! and never writes anything. A ready plan for a write operation
//! (sign/extract/cosign/countersign) requires an explicit output
//! destination; verification is read-only and does not. Type comes from
//! parsed structure alone — the service never sees a filename.

use serde::Serialize;
use sha2::Digest as _;

fn sha256_hex(data: &[u8]) -> String {
    format!("{:x}", sha2::Sha256::digest(data))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CmsPreviewError {
    /// Input unreadable, empty, oversized or undecodable as CMS.
    MalformedInput,
    /// Decodes as CMS but not a SignedData structure.
    UnsupportedType,
    /// Operation is not one of the five supported verbs.
    UnsupportedOperation,
    /// A write operation without an explicit output destination — the
    /// plan can never be ready because there is nowhere to publish.
    MissingDestination,
    /// Verification is read-only: an output destination makes no sense
    /// and is rejected rather than silently ignored.
    UnexpectedDestination,
}

impl CmsPreviewError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::MalformedInput => "cms-malformed",
            Self::UnsupportedType => "cms-not-signed-data",
            Self::UnsupportedOperation => "unsupported-cms-operation",
            Self::MissingDestination => "write-requires-destination",
            Self::UnexpectedDestination => "verify-is-read-only",
        }
    }
}

#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct CmsPreview {
    pub operation: String,
    pub input_sha256: String,
    /// Actual parsed structure — never extension-derived.
    pub content_type: String,
    pub encapsulated: bool,
    pub content_sha256: Option<String>,
    pub signer_count: u32,
    /// SHA-256 fingerprints of signer certificates, ordered by signer
    /// index — the stable identifiers the review contract requires.
    pub signer_fingerprints: Vec<String>,
    pub output: Option<String>,
    /// Ready means: validation passed AND every requirement of the
    /// operation is met. Never implies authorization or token access.
    pub ready: bool,
    pub network_contacted: bool,
    pub token_accessed: bool,
    pub write_performed: bool,
}

pub const CMS_OPERATIONS: [&str; 5] = ["verify", "sign", "extract", "cosign", "countersign"];

fn is_write_operation(operation: &str) -> bool {
    matches!(operation, "sign" | "extract" | "cosign" | "countersign")
}

/// Inspect the CMS bytes and validate the proposed operation into a
/// preview. Pure: the only input is the byte content and the request
/// shape — no filesystem, no network, no token.
pub fn preview_cms(
    cms: &[u8],
    operation: &str,
    output: Option<&str>,
) -> Result<CmsPreview, CmsPreviewError> {
    if !CMS_OPERATIONS.contains(&operation) {
        return Err(CmsPreviewError::UnsupportedOperation);
    }
    // Destination discipline is validated before any parsing so a
    // malformed input can never distract from a malformed request.
    if is_write_operation(operation) && output.is_none() {
        return Err(CmsPreviewError::MissingDestination);
    }
    if operation == "verify" && output.is_some() {
        return Err(CmsPreviewError::UnexpectedDestination);
    }
    let inspection = crate::cms_inspect::inspect(cms).map_err(|error| match error {
        crate::cms_inspect::InspectError::Malformed => CmsPreviewError::MalformedInput,
        crate::cms_inspect::InspectError::UnsupportedType => CmsPreviewError::UnsupportedType,
    })?;
    // Signer identifiers: certificate fingerprints in signer order,
    // extracted per index — never collapsed to signer zero, and a
    // missing entry is never invented.
    let mut signer_fingerprints = Vec::new();
    for index in 0..inspection.signer_count {
        if let Some((signer, _)) = crate::certchain::signer_and_certificates_for(cms, index) {
            signer_fingerprints.push(sha256_hex(&signer));
        }
    }
    Ok(CmsPreview {
        operation: operation.into(),
        input_sha256: inspection.input_sha256.clone(),
        content_type: "signedData".into(),
        encapsulated: inspection.encapsulated,
        content_sha256: inspection.content_sha256.clone(),
        signer_count: inspection.signer_count,
        signer_fingerprints,
        output: output.map(str::to_string),
        ready: true,
        network_contacted: false,
        token_accessed: false,
        write_performed: false,
    })
}
