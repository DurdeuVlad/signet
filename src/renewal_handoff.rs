//! Authorized provider handoff (slice 09.03, cases R04/R05): the ONLY
//! way to reach the provider is through a validated, unexpired plan that
//! binds the exact provider URL — and even a successful browser handoff
//! can only ever report `handoff_required`, because what happens on the
//! provider's page is outside every boundary this software controls.
//! `completed_verified` does not exist in the outcome vocabulary.

use serde::{Deserialize, Serialize};

/// A handoff plan produced offline: binds certificate fingerprint, the
/// exact provider URL and a validity window. Contains no PIN, identity
/// scan or payment data — structurally, the fields do not exist.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct HandoffPlan {
    pub schema_version: String,
    pub certificate_sha256: String,
    pub provider_url: String,
    /// Plan validity deadline as Unix epoch seconds — an expired plan
    /// cannot launch anything.
    pub valid_until_epoch: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HandoffError {
    /// Plan JSON unparseable or wrong schema.
    PlanMalformed,
    /// The plan's validity window has passed.
    PlanExpired,
    /// URL is not the known official provider origin.
    NonProviderUrl,
    /// Browser launch definitively failed.
    LaunchFailed,
}

impl HandoffError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::PlanMalformed => "handoff-plan-malformed",
            Self::PlanExpired => "handoff-plan-expired",
            Self::NonProviderUrl => "handoff-non-provider-url",
            Self::LaunchFailed => "handoff-launch-failed",
        }
    }
}

/// The outcome of an authorized handoff. There is deliberately no
/// `completed_verified` state — the provider interaction is outside the
/// trust boundary, so the strongest truthful report is that the handoff
/// occurred and the user must complete and verify there.
#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct HandoffOutcome {
    /// Always exactly `handoff_required`.
    pub status: &'static str,
    pub url_opened: String,
    pub certificate_sha256: String,
    /// False attestations asserted, not implied.
    pub renewal_completed: bool,
    pub certificate_replaced: bool,
}

/// The known official provider origin — the only URL a plan may carry.
pub const PROVIDER_ORIGIN: &str = "https://digisign.ro/";

/// Validate a plan against the handoff contract. Everything rejectable
/// rejects BEFORE any browser action: malformed, expired, or non-provider
/// URL. URL validation is origin-exact: the provider origin itself or a
/// path beneath it — lookalikes (suffix tricks, userinfo, other hosts)
/// reject.
pub fn validate_handoff_plan(plan: &HandoffPlan, now_epoch: i64) -> Result<(), HandoffError> {
    if plan.schema_version != "1.0" {
        return Err(HandoffError::PlanMalformed);
    }
    if now_epoch >= plan.valid_until_epoch {
        return Err(HandoffError::PlanExpired);
    }
    if !is_provider_url(&plan.provider_url) {
        return Err(HandoffError::NonProviderUrl);
    }
    Ok(())
}

fn is_provider_url(url: &str) -> bool {
    // Origin-exact match or strict path-beneath. Rejects:
    // - different scheme or host (https://evil.example/…)
    // - suffix lookalikes (https://digisign.ro.evil.example/)
    // - userinfo tricks (https://digisign.ro@evil.example/)
    url == PROVIDER_ORIGIN.trim_end_matches('/')
        || url == PROVIDER_ORIGIN
        || url.starts_with(PROVIDER_ORIGIN)
}

/// Execute an authorized handoff through a caller-supplied launcher.
/// The launcher is injectable: tests record the launch without touching
/// a real browser, the CLI passes the OS handler. Validation always
/// precedes launching. Success still only reports `handoff_required`.
pub fn execute_handoff(
    plan: &HandoffPlan,
    now_epoch: i64,
    launch: impl FnOnce(&str) -> Result<(), ()>,
) -> Result<HandoffOutcome, HandoffError> {
    validate_handoff_plan(plan, now_epoch)?;
    launch(&plan.provider_url).map_err(|_| HandoffError::LaunchFailed)?;
    Ok(HandoffOutcome {
        status: "handoff_required",
        url_opened: plan.provider_url.clone(),
        certificate_sha256: plan.certificate_sha256.clone(),
        renewal_completed: false,
        certificate_replaced: false,
    })
}

/// Provenance-honest provider instructions display: no verified guidance
/// exists until independently retrieved and verified, so the display is
/// the source-of-truth pointer plus honest absence — never fabricated
/// currency.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct InstructionsDisplay {
    pub provider_source_url: &'static str,
    pub verified_guidance_available: bool,
    pub retrieval_date: &'static str,
    pub stale_information: bool,
    pub verify_at_source: bool,
    pub endpoint_disclosed: bool,
    pub online_lookup: &'static str,
    pub nothing_sensitive_sent: bool,
}
