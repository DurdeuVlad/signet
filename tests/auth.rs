//! Acceptance evidence for private authentication (08.04): exactly one
//! login attempt per run, save-after-success ordering, no automatic
//! deletion or retry of stored credentials, and structural rejection of
//! non-interactive PIN entry (K03/K05).

use std::path::PathBuf;

use signet::auth::{self, AuthReport, LoginOutcome};
use signet::identity::CatalogError;
use signet::token_auth::FakeAuthPort;
use signet::vault;

fn dir_for(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("signet-auth-{label}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn fp(seed: u8) -> String {
    format!("{:064x}", seed as u64 + 1)
}

fn enroll(dir: &std::path::Path) -> String {
    let mut vault = vault::load(dir).unwrap();
    let token = vault
        .add_token(
            &format!("{:064x}", 42u64),
            "Synthetic Token",
            &[fp(1)],
            "user",
        )
        .unwrap();
    vault.save().unwrap();
    token
}

fn scripted(report_dir: &std::path::Path, port: &mut FakeAuthPort, script: &[&str]) -> AuthReport {
    let mut answers = script.iter();
    let mut prompt = |_: &str| {
        answers
            .next()
            .map(|answer| (*answer).to_string())
            .ok_or(CatalogError::ConsoleUnavailable)
    };
    auth::run_with_prompt(report_dir, port, &mut prompt)
}

/// Success path end-to-end: login succeeds once, consent stores the PIN,
/// and the stored value round-trips through the encrypted vault.
#[test]
fn success_stores_pin_only_after_login_and_consent() {
    let dir = dir_for("success");
    let _token = enroll(&dir);
    let mut port = FakeAuthPort::new("1234");
    // menu choice 1, PIN, consent YES, final press-enter
    let report = scripted(&dir, &mut port, &["1", "1234", "YES", ""]);
    assert!(
        matches!(report, AuthReport::SavedAndAuthenticated),
        "report mismatch"
    );
    assert_eq!(port.attempts(), 1, "exactly one login attempt");
    let token = vault::load(&dir).unwrap().token_ids().remove(0);
    assert_eq!(
        vault::load(&dir).unwrap().pin_value(&token).as_deref(),
        Some("1234")
    );
}

/// K03/K05 core: a wrong PIN causes exactly one attempt, stores nothing,
/// and never deletes or mutates a previously stored credential.
#[test]
fn wrong_pin_single_attempt_preserves_stored_credential() {
    let dir = dir_for("wrongpin");
    let token = enroll(&dir);
    // Pre-store a credential directly (simulating prior successful auth).
    let mut vault = vault::load(&dir).unwrap();
    vault.set_pin(&token, "9999").unwrap();
    vault.save().unwrap();
    let before = std::fs::read(dir.join("identity-vault.bin")).unwrap();

    // The stored credential exists, so the flow authenticates with it
    // against a token expecting a different PIN — exactly one attempt,
    // rejection, and the credential is preserved byte-for-byte.
    let mut port = FakeAuthPort::new("1111");
    let report = scripted(&dir, &mut port, &["1", ""]);
    assert!(matches!(report, AuthReport::Rejected), "report mismatch");
    assert_eq!(port.attempts(), 1);
    assert_eq!(
        vault::load(&dir).unwrap().pin_value(&token).as_deref(),
        Some("9999"),
        "stored credential must survive rejection"
    );
    // No vault write happened at all: the file is byte-identical.
    assert_eq!(
        std::fs::read(dir.join("identity-vault.bin")).unwrap(),
        before
    );
}

/// Storage never precedes success: a wrong fresh PIN leaves the vault
/// without any PIN even when the operator would have consented.
#[test]
fn failed_login_never_stores_even_with_consent() {
    let dir = dir_for("nostore");
    let _token = enroll(&dir);
    let mut port = FakeAuthPort::new("1234");
    // wrong PIN entered; consent answer is irrelevant — never reached.
    let report = scripted(&dir, &mut port, &["1", "0000", ""]);
    assert!(matches!(report, AuthReport::Rejected));
    assert_eq!(port.attempts(), 1);
    let token = vault::load(&dir).unwrap().token_ids().remove(0);
    assert!(vault::load(&dir).unwrap().pin_value(&token).is_none());
}

/// Declining consent after successful login leaves nothing stored.
#[test]
fn declined_consent_stores_nothing() {
    let dir = dir_for("decline");
    let _token = enroll(&dir);
    let mut port = FakeAuthPort::new("1234");
    let report = scripted(&dir, &mut port, &["1", "1234", "no", ""]);
    assert!(
        matches!(report, AuthReport::AuthenticatedNotStored),
        "report mismatch"
    );
    let token = vault::load(&dir).unwrap().token_ids().remove(0);
    assert!(vault::load(&dir).unwrap().pin_value(&token).is_none());
}

/// Empty input is rejected before any login attempt — no attempt counted.
#[test]
fn empty_input_attempts_nothing() {
    let dir = dir_for("empty");
    let _token = enroll(&dir);
    let mut port = FakeAuthPort::new("1234");
    let report = scripted(&dir, &mut port, &["1", ""]);
    assert!(matches!(report, AuthReport::Cancelled), "report mismatch");
    assert_eq!(port.attempts(), 0, "empty input must not reach the token");
}

/// Correct stored credential authenticates without any PIN entry.
#[test]
fn stored_credential_login_needs_no_fresh_entry() {
    let dir = dir_for("stored");
    let token = enroll(&dir);
    let mut vault = vault::load(&dir).unwrap();
    vault.set_pin(&token, "1234").unwrap();
    vault.save().unwrap();
    let mut port = FakeAuthPort::new("1234");
    let report = scripted(&dir, &mut port, &["1", ""]);
    assert!(
        matches!(report, AuthReport::SavedAndAuthenticated),
        "report mismatch"
    );
    assert_eq!(port.attempts(), 1);
}

/// LoginOutcome mapping honesty at the engine level.
#[test]
fn engine_outcomes_are_distinct() {
    let dir = dir_for("engine");
    let token = enroll(&dir);
    let vault = vault::load(&dir).unwrap();
    let mut correct = FakeAuthPort::new("1234");
    assert_eq!(
        auth::login_with_stored(&vault, &token, &mut correct),
        LoginOutcome::TokenUnknown,
        "no stored pin means no stored login"
    );
    let mut port = FakeAuthPort::new("1234");
    assert_eq!(
        auth::login_attempt(false, "x", &mut port),
        LoginOutcome::TokenUnknown
    );
    assert_eq!(port.attempts(), 0, "unknown token attempts nothing");
}

/// K03 process-level: piped stdin is rejected before any prompt with a
/// failing exit status, and no vault mutation occurs. Environment
/// variables cannot smuggle a PIN either — the rejection happens first.
#[test]
fn piped_input_and_env_vars_are_rejected_before_prompts() {
    let dir = dir_for("k03");
    let _token = enroll(&dir);
    let before = std::fs::read(dir.join("identity-vault.bin")).unwrap();
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(["auth", "--json"])
        .env("SIGNET_TEST_CATALOG_DIR", &dir)
        // Attack surface probe: if any of these were read, a PIN could
        // flow without interaction. They must be ignored entirely.
        .env("SIGNET_PIN", "1234")
        .env("PIN", "1234")
        .env("TOKEN_PIN", "1234")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write as _;
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"1\n1234\nYES\n")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("private-console-unavailable"), "{text}");
    assert_ne!(
        output.status.code().unwrap_or(0),
        0,
        "exit must reflect failure"
    );
    assert_eq!(
        std::fs::read(dir.join("identity-vault.bin")).unwrap(),
        before
    );
}

/// Criterion 1's flags prong: a PIN supplied as a command-line argument
/// is not a valid invocation at all — the parser rejects it before any
/// flow exists.
#[test]
fn pin_flags_are_not_valid_invocations() {
    for args in [
        vec!["auth", "--pin", "1234"],
        vec!["auth", "--pin=1234"],
        vec!["auth", "1234"],
    ] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_signet"))
            .args(&args)
            .arg("--json")
            .output()
            .unwrap();
        assert_ne!(output.status.code().unwrap_or(0), 0, "{args:?} must fail");
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(!text.contains("1234"), "argument value echoed: {text}");
    }
}
