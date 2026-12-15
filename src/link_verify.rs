//! Identity-bound token selection (slice 15.04): an approved link binds
//! an identity, a token identifier and a certificate fingerprint as one
//! tuple. Resolution is strict: every element must match exactly, any
//! divergence rejects with the exact element named — never a partial
//! match, never a silent re-link to whatever token happens to be
//! present.

use serde::Serialize;

/// The approved link: what the user authorized as a unit.
#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct ApprovedLink {
    pub identity_id: String,
    pub token_identifier: String,
    pub certificate_sha256: String,
}

/// The observed tuple at resolution time.
pub struct ObservedState<'a> {
    pub identity_id: &'a str,
    pub token_identifier: &'a str,
    pub certificate_sha256: &'a str,
}

#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct LinkResolution {
    /// Exact element-by-element divergence report. Empty means the
    /// link holds. Non-empty NEVER means "close enough" — resolution
    /// fails, period.
    pub divergences: Vec<&'static str>,
    pub link_holds: bool,
    /// Structural honesty: resolution observes and compares; it never
    /// mutates the link, never re-binds, never touches the token.
    pub relink_attempted: bool,
    pub token_accessed: bool,
}

/// Resolve the observed state against the approved link. Pure
/// comparison — the strictest possible semantics with exact per-element
/// divergence reporting.
pub fn resolve_link(approved: &ApprovedLink, observed: &ObservedState) -> LinkResolution {
    let mut divergences = Vec::new();
    if observed.identity_id != approved.identity_id {
        divergences.push("identity-mismatch");
    }
    if observed.token_identifier != approved.token_identifier {
        divergences.push("token-mismatch");
    }
    if !observed
        .certificate_sha256
        .eq_ignore_ascii_case(&approved.certificate_sha256)
    {
        divergences.push("certificate-mismatch");
    }
    LinkResolution {
        link_holds: divergences.is_empty(),
        divergences,
        relink_attempted: false,
        token_accessed: false,
    }
}

/// Case-insensitive fingerprint equality is the ONLY normalization —
/// hex case is presentation, not identity. Everything else is exact.
pub fn fingerprint_matches(approved_hex: &str, observed_hex: &str) -> bool {
    approved_hex.len() == observed_hex.len() && approved_hex.eq_ignore_ascii_case(observed_hex)
}
