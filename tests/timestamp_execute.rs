//! Execute-ceremony refusal evidence (issue #26 slice 2): every gate
//! fires BEFORE any network object exists. Unbound authorization
//! refuses rather than silently trusting; expiry, drifted input and
//! missing input each refuse distinctly. Network-success paths are
//! honestly integration-gated (a real TSA endpoint is required) and
//! recorded as such — no fabricated transport success.

#![cfg(windows)]

use signet::timestamp_execute::{ExecuteError, execute_plan};
use signet::timestamp_preview::preview_timestamp_with_authorization;

fn input_file(content: &[u8]) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "signet-tsexec-{}-{}.bin",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::write(&path, content).unwrap();
    path
}


fn digest_of(text: &str) -> String {
    signet::plan::CanonicalPlan::validate_text(text, None)
        .expect("test plans validate")
        .1
}

fn plan_text(input: &std::path::Path, authorized: &[String], endpoint: &str) -> String {
    let out = std::env::temp_dir()
        .join(format!("signet-tsexec-out-{}.tsr", std::process::id()))
        .to_string_lossy()
        .replace('\\', "/");
    let (_preview, plan) = preview_timestamp_with_authorization(
        input,
        Some(&out),
        "pades-b-t",
        endpoint,
        2_000_000_000,
        authorized,
    )
    .expect("preview builds");
    serde_json::to_string(&plan.expect("executable preview yields a plan")).unwrap()
}

#[test]
fn unbound_authorization_refuses_before_network() {
    let input = input_file(b"content requiring a timestamp");
    // No authorization fingerprints at mint time → the plan carries
    // the unbound certificate-binding marker.
    let text = plan_text(&input, &[], "https://tsa.example.com/sign");
    let digest = digest_of(&text);
    let error = execute_plan(&text, Some(&digest), 1_000_000_000).unwrap_err();
    assert_eq!(
        error,
        ExecuteError::AuthorizationUnbound,
        "unbound authorization refuses precisely — silent trust is the failure this gate exists to prevent"
    );
    assert_eq!(error.reason(), "authorization-unbound-refused");
    std::fs::remove_file(&input).ok();
}

#[test]
fn expired_plan_refuses() {
    let input = input_file(b"content");
    let fingerprint = "cc".repeat(32);
    let text = plan_text(&input, &[fingerprint], "https://tsa.example.com/sign");
    // Plan expiry is 2_000_000_000; executing after it refuses.
    let digest = digest_of(&text);
    let error = execute_plan(&text, Some(&digest), 2_000_000_001).unwrap_err();
    assert_eq!(error, ExecuteError::PlanExpired);
    std::fs::remove_file(&input).ok();
}

#[test]
fn drifted_input_refuses_before_network() {
    let input = input_file(b"original content at mint time");
    let fingerprint = "dd".repeat(32);
    let text = plan_text(&input, &[fingerprint], "https://tsa.example.com/sign");
    // Mutate the input AFTER the plan was minted — the exact
    // substitution attack the hash binding exists to defeat.
    std::fs::write(&input, b"mutated content").unwrap();
    let digest = digest_of(&text);
    let error = execute_plan(&text, Some(&digest), 1_000_000_000).unwrap_err();
    assert_eq!(
        error,
        ExecuteError::InputMismatch,
        "drifted input refuses before any network use — timestamping different bytes than reviewed is the substitution"
    );
    std::fs::remove_file(&input).ok();
}

#[test]
fn missing_input_refuses() {
    let input = input_file(b"content that will be deleted");
    let fingerprint = "ee".repeat(32);
    let text = plan_text(&input, &[fingerprint], "https://tsa.example.com/sign");
    std::fs::remove_file(&input).unwrap();
    let digest = digest_of(&text);
    let error = execute_plan(&text, Some(&digest), 1_000_000_000).unwrap_err();
    assert_eq!(error, ExecuteError::InputUnreadable);
}

#[test]
fn wrong_operation_plan_refuses() {
    // A plan minted for a different operation must never execute
    // through the timestamp path — cross-ceremony confusion fails closed.
    let input = input_file(b"content");
    let fingerprint = "ff".repeat(32);
    let real = plan_text(&input, &[fingerprint], "https://tsa.example.com/sign");
    let wrong = real.replace(
        "\"operation\":\"timestamp\"",
        "\"operation\":\"pdf-sign\"",
    );
    let error = execute_plan(&wrong, None, 1_000_000_000).unwrap_err();
    assert_eq!(error, ExecuteError::PlanInvalid);
    std::fs::remove_file(&input).ok();
}

// Honest integration-gap recording: transport-success paths — token
// publication, output collision on publish, receipt contents — require
// a live RFC 3161 endpoint and are environment-dependent. The publish
// primitive's own collision/no-overwrite behavior is proven in the
// publish module's tests; the refusal ordering proven here is the
// execute ceremony's security contract.
