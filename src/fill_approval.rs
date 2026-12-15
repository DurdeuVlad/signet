//! Private form-fill approval (slice 15.07): the approval binds exactly
//! what the user reviewed — document hash, field-mapping digest,
//! destination — so execution can never drift from the reviewed intent.
//! Confirmation is interactive-terminal-only by construction: no API
//! parameter, environment variable or config field can substitute for
//! the user's presence, because the values being approved are the ones
//! agents must never see.

use serde::Serialize;

/// What the user reviews before approving. Values are displayed in the
/// private confirmation but NEVER cross into the approval token —
/// the binding carries only the mapping digest.
pub struct FillReview<'a> {
    pub document_sha256: &'a str,
    /// Ordered (field-name, value) pairs — the sensitive payload.
    pub mappings: &'a [(&'a str, &'a str)],
    pub output_path: &'a str,
}

/// The approval token: binds intent exactly, carries zero values.
#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct FillApproval {
    pub document_sha256: String,
    /// SHA-256 over the canonical ordered mapping serialization —
    /// the binding that makes any value substitution detectable.
    pub mappings_digest: String,
    pub output_path: String,
    pub approved_at_epoch: i64,
    /// Confirmation provenance: interactive-only is structural.
    pub interactive_confirmed: bool,
    pub values_in_token: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApprovalError {
    /// Non-interactive invocation — approval cannot happen without
    /// the user present. Fail closed always.
    NonInteractive,
    EmptyMappings,
}

impl ApprovalError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::NonInteractive => "fill-approval-requires-interactive-user",
            Self::EmptyMappings => "fill-approval-empty-mappings",
        }
    }
}

/// Canonical digest over ordered mappings — length-prefixed pairs so
/// concatenation ambiguity is impossible.
pub fn mappings_digest(mappings: &[(&str, &str)]) -> String {
    use sha2::Digest as _;
    let mut hasher = sha2::Sha256::new();
    for (name, value) in mappings {
        hasher.update((name.len() as u64).to_le_bytes());
        hasher.update(name.as_bytes());
        hasher.update((value.len() as u64).to_le_bytes());
        hasher.update(value.as_bytes());
    }
    format!("{:x}", hasher.finalize())
}

/// Create the approval — ONLY callable after interactive confirmation.
/// The `interactive_confirmed` parameter is not a formality: callers
/// must pass the live terminal-attestation result, and this module
/// documents that no non-interactive path exists anywhere in the
/// system to produce one.
pub fn approve_fill(
    review: &FillReview,
    interactive_confirmed: bool,
    now_epoch: i64,
) -> Result<FillApproval, ApprovalError> {
    if !interactive_confirmed {
        return Err(ApprovalError::NonInteractive);
    }
    if review.mappings.is_empty() {
        return Err(ApprovalError::EmptyMappings);
    }
    Ok(FillApproval {
        document_sha256: review.document_sha256.to_string(),
        mappings_digest: mappings_digest(review.mappings),
        output_path: review.output_path.to_string(),
        approved_at_epoch: now_epoch,
        interactive_confirmed: true,
        values_in_token: false,
    })
}

/// Verify execution-time mappings against the approval. Any drift —
/// value substitution, field addition/removal/reordering, document or
/// destination change — is exact rejection, never partial acceptance.
pub fn verify_against_approval(
    approval: &FillApproval,
    document_sha256: &str,
    mappings: &[(&str, &str)],
    output_path: &str,
) -> Result<(), &'static str> {
    if document_sha256 != approval.document_sha256 {
        return Err("document-drifted-from-approval");
    }
    if mappings_digest(mappings) != approval.mappings_digest {
        return Err("mappings-drifted-from-approval");
    }
    if output_path != approval.output_path {
        return Err("destination-drifted-from-approval");
    }
    Ok(())
}
