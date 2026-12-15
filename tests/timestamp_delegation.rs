//! Delegated-approval ceremony evidence (issue #26 slice 3a): the
//! human mints single-use approvals through a terminal-gated verb;
//! the agent consumes them exactly once. Forged, replayed, misbound
//! and cross-operation tokens all refuse before any network object
//! exists. The digest-copy authorization layer is proven separately:
//! missing and mismatching digests refuse distinctly.

#![cfg(windows)]

use signet::timestamp_execute::{ExecuteError, approve_delegated, execute_delegated, execute_plan};
use signet::timestamp_preview::preview_timestamp_with_authorization;

fn input_file(content: &[u8]) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "signet-tsdeleg-{}-{}.bin",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::write(&path, content).unwrap();
    path
}

fn registry_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "signet-tsdeleg-reg-{}-{}-{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn plan_text(input: &std::path::Path) -> String {
    let out = std::env::temp_dir()
        .join(format!("signet-tsdeleg-out-{}.tsr", std::process::id()))
        .to_string_lossy()
        .replace('\\', "/");
    // Port 1 on localhost: structurally closed, so any accidental
    // network dispatch fails fast rather than depending on the outside.
    let (_preview, plan) = preview_timestamp_with_authorization(
        input,
        Some(&out),
        "pades-b-t",
        "https://localhost:1/sign",
        2_000_000_000,
        &["ab".repeat(32)],
    )
    .expect("preview builds");
    serde_json::to_string(&plan.expect("executable preview yields a plan")).unwrap()
}

fn digest_of(text: &str) -> String {
    signet::plan::CanonicalPlan::validate_text(text, None)
        .expect("test plans validate")
        .1
}

fn approving_prompt(answer: &str) -> impl FnMut(&str) -> Result<String, ExecuteError> + '_ {
    move |_text| Ok(answer.to_string())
}

#[test]
fn missing_and_mismatched_authorization_refuse_distinctly() {
    let input = input_file(b"content");
    let text = plan_text(&input);
    let error = execute_plan(&text, None, 1_000_000_000).unwrap_err();
    assert_eq!(error, ExecuteError::AuthorizationMissing);
    // A digest of DIFFERENT content — the human authorized something else.
    let wrong = "00".repeat(32);
    let error = execute_plan(&text, Some(&wrong), 1_000_000_000).unwrap_err();
    assert_eq!(error, ExecuteError::AuthorizationMismatch);
    std::fs::remove_file(&input).ok();
}

#[test]
fn declined_confirmation_mints_nothing() {
    let input = input_file(b"content");
    let text = plan_text(&input);
    let registry = registry_dir("decline");
    let error = approve_delegated(&text, &registry, 1_000_000_000, &mut approving_prompt("no"))
        .unwrap_err();
    assert_eq!(error, ExecuteError::Declined);
    // Nothing minted means nothing consumable: even a correct-shape
    // attempt with a fabricated token refuses.
    let forged = "ab".repeat(32);
    let error = execute_delegated(&text, &forged, &registry, 1_000_000_000).unwrap_err();
    assert_eq!(error, ExecuteError::ApprovalInvalid);
    std::fs::remove_file(&input).ok();
    std::fs::remove_dir_all(&registry).ok();
}

#[test]
fn minted_approval_consumes_exactly_once_then_replay_refuses() {
    let input = input_file(b"content");
    let text = plan_text(&input);
    let registry = registry_dir("happy");
    let token = approve_delegated(
        &text,
        &registry,
        1_000_000_000,
        &mut approving_prompt("timestamp"),
    )
    .expect("exact-phrase confirmation mints");
    assert_eq!(token.len(), 64, "256-bit hex token");
    // Consumption succeeds — execution then fails ONLY at the
    // transport layer (localhost:1 is closed), proving every ceremony
    // gate passed. Never a network success claim.
    let error = execute_delegated(&text, &token, &registry, 1_000_000_000).unwrap_err();
    assert_eq!(
        error,
        ExecuteError::TransportFailed,
        "all ceremony gates passed; only the deliberately-closed endpoint fails"
    );
    // Replay: the same token can never execute twice — one approval,
    // one execution.
    let error = execute_delegated(&text, &token, &registry, 1_000_000_000).unwrap_err();
    assert_eq!(
        error,
        ExecuteError::ApprovalInvalid,
        "replay refuses before any network use — single-use is atomic"
    );
    std::fs::remove_file(&input).ok();
    std::fs::remove_dir_all(&registry).ok();
}

#[test]
fn approval_bound_to_different_plan_refuses() {
    let input = input_file(b"content one");
    let other_input = input_file(b"content two - different digest");
    let registry = registry_dir("misbound");
    let token = approve_delegated(
        &plan_text(&input),
        &registry,
        1_000_000_000,
        &mut approving_prompt("timestamp"),
    )
    .expect("minting succeeds");
    // Same token, DIFFERENT plan — substitution voids the approval.
    let error =
        execute_delegated(&plan_text(&other_input), &token, &registry, 1_000_000_000).unwrap_err();
    assert_eq!(
        error,
        ExecuteError::ApprovalInvalid,
        "an approval bound to one plan can never execute another"
    );
    std::fs::remove_file(&input).ok();
    std::fs::remove_file(&other_input).ok();
    std::fs::remove_dir_all(&registry).ok();
}

#[test]
fn expired_plan_cannot_be_approved() {
    let input = input_file(b"content");
    let text = plan_text(&input);
    let registry = registry_dir("expired");
    let error = approve_delegated(
        &text,
        &registry,
        2_000_000_001, // after the plan's expiry
        &mut approving_prompt("timestamp"),
    )
    .unwrap_err();
    assert_eq!(error, ExecuteError::PlanExpired);
    std::fs::remove_file(&input).ok();
    std::fs::remove_dir_all(&registry).ok();
}
