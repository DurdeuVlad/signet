//! Offline certificate renewal preview: expiry facts computed from the
//! certificate itself, eligibility honestly unknown whenever current
//! provider rules are unavailable — which is always the case offline.
//! A local status never implies a renewal was requested, paid, approved,
//! issued or installed.

use crate::cert_compare::public_view;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RenewalPreviewError {
    MalformedCertificate,
}

impl RenewalPreviewError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::MalformedCertificate => "certificate-malformed",
        }
    }
}

/// Provider rules provenance: retrieval date decides freshness. Rules
/// without a verifiable recent retrieval are stale; stale or absent rules
/// can never yield a known eligibility.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProviderRules {
    Unavailable,
    Retrieved { retrieval_epoch: i64 },
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct RenewalPreview {
    pub certificate_sha256: String,
    pub not_after_epoch: i64,
    pub not_before_epoch: i64,
    pub now_epoch: i64,
    pub seconds_remaining: i64,
    pub expired: bool,
    /// Never inferred from days remaining: only fresh verified provider
    /// rules could yield a known eligibility, and no supported provider
    /// API exists — offline preview is always honestly unknown.
    pub eligibility: &'static str,
    pub provider_rules: &'static str,
    pub stale_information: bool,
    /// Structural honesty flags: preview opens nothing external.
    pub network_access: bool,
    pub token_access: bool,
    pub browser_opened: bool,
    pub renewal_not_requested: bool,
}

/// Rules older than this many seconds can never be presented as current.
const RULES_FRESHNESS_SECONDS: i64 = 30 * 24 * 60 * 60;

pub fn preview_renewal(
    certificate_der: &[u8],
    now_epoch: i64,
    rules: &ProviderRules,
) -> Result<RenewalPreview, RenewalPreviewError> {
    let view = public_view(certificate_der).ok_or(RenewalPreviewError::MalformedCertificate)?;
    let (rules_state, stale) = match rules {
        ProviderRules::Unavailable => ("unavailable", true),
        ProviderRules::Retrieved { retrieval_epoch } => {
            let stale = now_epoch - retrieval_epoch > RULES_FRESHNESS_SECONDS;
            (if stale { "stale" } else { "retrieved" }, stale)
        }
    };
    Ok(RenewalPreview {
        certificate_sha256: view.sha256,
        not_after_epoch: view.not_after_epoch,
        not_before_epoch: view.not_before_epoch,
        now_epoch,
        seconds_remaining: view.not_after_epoch - now_epoch,
        expired: now_epoch >= view.not_after_epoch,
        eligibility: "unknown",
        provider_rules: rules_state,
        stale_information: stale,
        network_access: false,
        token_access: false,
        browser_opened: false,
        renewal_not_requested: true,
    })
}
