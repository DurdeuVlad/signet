//! Timestamp execute service layer: the canonical-plan ceremony for
//! `timestamp execute`. Ordering is the security contract — plan
//! validity, expiry, authorization binding and input hash are ALL
//! decided before any network object exists. Unbound authorization
//! refuses rather than silently trusting whatever answers. The token
//! publishes atomically with no-overwrite; failure at any layer
//! produces no output and no untimestamped success.

#![cfg(windows)]

use serde::Serialize;

use crate::plan::CanonicalPlan;
use crate::timestamp_request::{RequestError, TimestampRequestPlan, execute_timestamp_request};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecuteError {
    PlanUnreadable,
    PlanInvalid,
    PlanExpired,
    /// The plan carries the unbound certificate marker — execution
    /// would have no trust basis, so it refuses precisely.
    AuthorizationUnbound,
    /// The plan lacks the parameters execution needs — malformed in
    /// the specific, never a guess.
    PlanIncomplete,
    InputMismatch,
    InputUnreadable,
    TransportFailed,
    ResponseInvalid,
    OutputCollision,
    OutputUnwritable,
    /// Entropy generation failed — never fall back to predictable nonces.
    PlatformUnavailable,
}

impl ExecuteError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::PlanUnreadable => "plan-unreadable",
            Self::PlanInvalid => "plan-invalid",
            Self::PlanExpired => "plan-expired",
            Self::AuthorizationUnbound => "authorization-unbound-refused",
            Self::PlanIncomplete => "plan-incomplete",
            Self::InputMismatch => "input-mismatch-plan-binding",
            Self::InputUnreadable => "input-unreadable",
            Self::TransportFailed => "transport-failed-never-retried",
            Self::ResponseInvalid => "response-invalid-never-untimestamped-success",
            Self::OutputCollision => "output-collision",
            Self::OutputUnwritable => "output-unwritable",
            Self::PlatformUnavailable => "platform-unavailable",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct TimestampReceipt {
    pub token_sha256: String,
    pub signer_sha256: String,
    pub output_identity: String,
    pub plan_sha256: String,
}

fn parameter<'a>(plan: &'a CanonicalPlan, name: &str) -> Option<&'a str> {
    plan.parameters
        .iter()
        .find(|p| p.name == name)
        .map(|p| p.value.as_str())
}

/// Execute a canonical timestamp plan. `now_epoch` is injected so
/// expiry logic is testable; transport is the production WinHTTP
/// implementation.
pub fn execute_plan(plan_text: &str, now_epoch: i64) -> Result<TimestampReceipt, ExecuteError> {
    let (canonical, plan_digest) =
        CanonicalPlan::validate_text(plan_text, None).map_err(|_| ExecuteError::PlanInvalid)?;
    let plan: CanonicalPlan =
        serde_json::from_str(&canonical).map_err(|_| ExecuteError::PlanInvalid)?;
    if plan.operation != "timestamp" {
        return Err(ExecuteError::PlanInvalid);
    }
    if now_epoch >= plan.expires_at_epoch as i64 {
        return Err(ExecuteError::PlanExpired);
    }
    // Authorization binding is mandatory: the unbound marker or a
    // missing authorization set refuses before anything network-shaped.
    if parameter(&plan, "certificate-binding").is_some() {
        return Err(ExecuteError::AuthorizationUnbound);
    }
    let authorized = parameter(&plan, "authorized-tsas")
        .map(|joined| {
            joined
                .split(' ')
                .filter(|fp| !fp.is_empty())
                .map(str::to_string)
                .collect::<Vec<String>>()
        })
        .filter(|set| !set.is_empty())
        .ok_or(ExecuteError::AuthorizationUnbound)?;
    let endpoint = parameter(&plan, "tsa-endpoint")
        .ok_or(ExecuteError::PlanIncomplete)?
        .to_string();

    // Input binding: the exact bytes the reviewer hashed.
    let input_bytes =
        std::fs::read(&plan.input_identity).map_err(|_| ExecuteError::InputUnreadable)?;
    use sha2::Digest as _;
    if format!("{:x}", sha2::Sha256::digest(&input_bytes)) != plan.input_sha256 {
        return Err(ExecuteError::InputMismatch);
    }

    let nonce = {
        use windows_sys::Win32::Security::Cryptography::{
            BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
        };
        let mut bytes = 0u64.to_be_bytes();
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                bytes.as_mut_ptr(),
                bytes.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status != 0 {
            return Err(ExecuteError::PlatformUnavailable);
        }
        u64::from_be_bytes(bytes)
    };
    let request_plan = TimestampRequestPlan {
        schema_version: "1.0".into(),
        endpoint,
        data_sha256: plan.input_sha256.clone(),
        valid_until_epoch: plan.expires_at_epoch as i64,
        authorized_tsas: authorized,
    };
    // The validated token bytes are what publish — capture the exact
    // response the transport returns so publication can never drift
    // from what execute_timestamp_request validated.
    let mut captured: Vec<u8> = Vec::new();
    let outcome = execute_timestamp_request(
        &request_plan,
        &input_bytes,
        now_epoch,
        nonce,
        |endpoint, query| {
            crate::tsa_transport::post_timestamp_query(endpoint, query)
                .map(|bytes| {
                    captured = bytes.clone();
                    bytes
                })
                .map_err(|_| ())
        },
    )
    .map_err(|error| match error {
        RequestError::TransportFailed => ExecuteError::TransportFailed,
        _ => ExecuteError::ResponseInvalid,
    })?;
    if captured.is_empty() {
        return Err(ExecuteError::ResponseInvalid);
    }

    crate::publish::publish_new_file(std::path::Path::new(&plan.output_identity), &captured)
        .map_err(|error| match error.kind {
            crate::publish::PublishErrorKind::Collision => ExecuteError::OutputCollision,
            _ => ExecuteError::OutputUnwritable,
        })?;

    Ok(TimestampReceipt {
        token_sha256: outcome.token_sha256,
        signer_sha256: outcome.signer_sha256,
        output_identity: plan.output_identity,
        plan_sha256: plan_digest,
    })
}
