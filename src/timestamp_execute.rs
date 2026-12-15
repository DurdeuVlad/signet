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
    /// No authorization digest supplied — the execute path never
    /// treats the plan file itself as proof of inspection.
    AuthorizationMissing,
    /// Supplied digest does not match the canonical plan — the human
    /// authorized something else, or nothing at all.
    AuthorizationMismatch,
    /// The human declined at the confirmation prompt — cancellation
    /// is a first-class outcome, never an error to paper over.
    Declined,
    /// The approval token is forged, stale, consumed or bound to
    /// different parameters — surfaced without distinction because
    /// the registry deliberately reveals nothing about which failed.
    ApprovalInvalid,
    /// The approval registry itself is unreachable — authorization
    /// unavailable, never a silent bypass.
    RegistryUnavailable,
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
            Self::AuthorizationMissing => "authorization-missing",
            Self::AuthorizationMismatch => "authorization-mismatch",
            Self::Declined => "declined-by-user",
            Self::ApprovalInvalid => "approval-invalid",
            Self::RegistryUnavailable => "authorization-unavailable",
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

/// Execute a canonical timestamp plan. `authorization` is the
/// caller-supplied plan digest proving the user inspected and
/// authorizes exactly this plan — independent of the plan file
/// itself, because a file cannot prove anyone read it. `now_epoch`
/// is injected so expiry logic is testable; transport is the
/// production WinHTTP implementation.
pub fn execute_plan(
    plan_text: &str,
    authorization: Option<&str>,
    now_epoch: i64,
) -> Result<TimestampReceipt, ExecuteError> {
    let (canonical, plan_digest) =
        CanonicalPlan::validate_text(plan_text, None).map_err(|_| ExecuteError::PlanInvalid)?;
    let plan: CanonicalPlan =
        serde_json::from_str(&canonical).map_err(|_| ExecuteError::PlanInvalid)?;
    if plan.operation != "timestamp" {
        return Err(ExecuteError::PlanInvalid);
    }
    // Missing or mismatching authorization refuses before any other
    // property of the operation — the authority question precedes
    // expiry, binding, input and everything network-shaped. Operation
    // validity precedes it because a plan for another operation is not
    // a timestamp plan at all (sign-execute ordering precedent).
    let authorization = authorization.ok_or(ExecuteError::AuthorizationMissing)?;
    if authorization != plan_digest {
        return Err(ExecuteError::AuthorizationMismatch);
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
/// The operation label binding approvals to exactly this ceremony —
/// an approval minted for any other operation can never execute a
/// timestamp.
pub const DELEGATED_OPERATION: &str = "timestamp-execute";

fn plan_digest_of(plan_text: &str) -> Result<(CanonicalPlan, String), ExecuteError> {
    let (canonical, digest) =
        CanonicalPlan::validate_text(plan_text, None).map_err(|_| ExecuteError::PlanInvalid)?;
    let plan: CanonicalPlan =
        serde_json::from_str(&canonical).map_err(|_| ExecuteError::PlanInvalid)?;
    if plan.operation != "timestamp" {
        return Err(ExecuteError::PlanInvalid);
    }
    Ok((plan, digest))
}

/// The human side of delegated execution: validate the plan, display
/// exactly what the agent will do — endpoint, input binding, output,
/// expiry — and only after exact-phrase confirmation mint a single-use
/// approval binding this plan's digest. Nothing network-shaped happens
/// here; minting is authorization, never execution.
pub fn approve_delegated<F>(
    plan_text: &str,
    registry_directory: &std::path::Path,
    now_epoch: i64,
    prompt: &mut F,
) -> Result<String, ExecuteError>
where
    F: FnMut(&str) -> Result<String, ExecuteError>,
{
    let (plan, digest) = plan_digest_of(plan_text)?;
    if now_epoch >= plan.expires_at_epoch as i64 {
        return Err(ExecuteError::PlanExpired);
    }
    let endpoint = parameter(&plan, "tsa-endpoint").unwrap_or("(none)");
    let mut review = String::from(
        "Signet delegated timestamp approval.
An agent will execute this exact timestamp after you approve.
",
    );
    use std::fmt::Write;
    write!(
        review,
        "TSA endpoint: {}
Input SHA-256: {}
Output: {}
Plan expires epoch: {}
Plan digest: {}
Type exactly 'timestamp' to authorize, anything else cancels: ",
        endpoint, plan.input_sha256, plan.output_identity, plan.expires_at_epoch, digest
    )
    .expect("writing to a string");
    let answer = prompt(&review)?;
    if answer.trim() != "timestamp" {
        return Err(ExecuteError::Declined);
    }
    crate::approvals::mint(registry_directory, DELEGATED_OPERATION, &digest, now_epoch)
        .map_err(|_| ExecuteError::RegistryUnavailable)
}

/// The agent side: consume the single-use approval bound to exactly
/// this plan's digest, then execute through the same service the CLI
/// uses. Consumption is atomic with verification — one approval
/// delegates exactly once; forged, stale, replayed or misbound tokens
/// all refuse before any network object exists.
pub fn execute_delegated(
    plan_text: &str,
    approval_token: &str,
    registry_directory: &std::path::Path,
    now_epoch: i64,
) -> Result<TimestampReceipt, ExecuteError> {
    let (_plan, digest) = plan_digest_of(plan_text)?;
    crate::approvals::consume(
        registry_directory,
        approval_token,
        DELEGATED_OPERATION,
        &digest,
        now_epoch,
    )
    .map_err(|_| ExecuteError::ApprovalInvalid)?;
    execute_plan(plan_text, Some(&digest), now_epoch)
}
