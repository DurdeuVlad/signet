//! Acceptance evidence for identity/token linking (15.03): many-to-many
//! links share one credential record; unlink and deletion preserve
//! everything else; the fake authentication port permits at most one
//! wrong attempt and no login outcome ever mutates a credential
//! (ID13/ID14/ID15/ID16).

use std::path::PathBuf;

use signet::token_auth::{AuthOutcome, AuthPort, FakeAuthPort, RealAuthPort};
use signet::vault::{self, VaultError};

fn dir_for(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("signet-links-{label}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn fp(seed: u8) -> String {
    format!("{:064x}", seed as u64 + 1)
}

fn enroll_token(vault: &mut vault::Vault, seed: u8) -> String {
    vault
        .add_token(
            &format!("{:064x}", seed as u64 + 100),
            &format!("Synthetic Token {seed}"),
            &[fp(seed)],
            "user",
        )
        .unwrap()
}

/// ID13: two profiles share one token — both links reference the single
/// token record; the PIN exists exactly once.
#[test]
fn two_identities_share_one_token_record() {
    let dir = dir_for("shared");
    let mut vault = vault::load(&dir).unwrap();
    let token = enroll_token(&mut vault, 1);
    vault.link("identity-a", &token).unwrap();
    vault.link("identity-b", &token).unwrap();
    vault.set_pin(&token, "0000").unwrap();
    vault.save().unwrap();

    let reloaded = vault::load(&dir).unwrap();
    assert_eq!(reloaded.linked_tokens("identity-a"), vec![token.clone()]);
    assert_eq!(reloaded.linked_tokens("identity-b"), vec![token.clone()]);
    assert_eq!(reloaded.token_users(&token).len(), 2);
    // Exactly one record exists — sharing is proven, not coincidence.
    assert_eq!(reloaded.token_ids().len(), 1);
    // One canonical record: replacing the PIN is visible for both users.
    assert_eq!(reloaded.pin_value(&token).as_deref(), Some("0000"));
}

/// ID14: one profile links two tokens distinctly; explicit token ids keep
/// the bindings separate.
#[test]
fn one_identity_links_two_tokens_distinctly() {
    let dir = dir_for("twotokens");
    let mut vault = vault::load(&dir).unwrap();
    let first = enroll_token(&mut vault, 1);
    let second = enroll_token(&mut vault, 2);
    vault.link("identity-a", &first).unwrap();
    vault.link("identity-a", &second).unwrap();
    vault.save().unwrap();

    let reloaded = vault::load(&dir).unwrap();
    let links = reloaded.linked_tokens("identity-a");
    assert_eq!(links.len(), 2);
    assert!(links.contains(&first) && links.contains(&second));
    // Certificate bindings stay per-token: no cross-inference.
    assert_eq!(reloaded.token_certificates(&first), vec![fp(1)]);
    assert_eq!(reloaded.token_certificates(&second), vec![fp(2)]);
}

/// ID15: replacing a PIN affects only the single token record; unlink or
/// identity deletion preserves the other profile, the token PIN and any
/// legacy credential (untouched by construction — no code path reads it).
#[test]
fn unlink_and_delete_preserve_credentials_and_other_links() {
    let dir = dir_for("preserve");
    let mut vault = vault::load(&dir).unwrap();
    let token = enroll_token(&mut vault, 1);
    vault.link("identity-a", &token).unwrap();
    vault.link("identity-b", &token).unwrap();
    vault.set_pin(&token, "1111").unwrap();
    vault
        .set_field("identity-a", "cnp", "0012345678901")
        .unwrap();
    vault
        .set_field("identity-b", "cnp", "1098765432100")
        .unwrap();
    vault.save().unwrap();

    // Replace the PIN — only this record changes.
    let mut vault = vault::load(&dir).unwrap();
    vault.set_pin(&token, "2222").unwrap();
    vault.save().unwrap();
    assert_eq!(
        vault::load(&dir).unwrap().pin_value(&token).as_deref(),
        Some("2222")
    );

    // Unlink identity-a: its other data and identity-b's link survive.
    let mut vault = vault::load(&dir).unwrap();
    vault.unlink("identity-a", &token).unwrap();
    vault.save().unwrap();
    let reloaded = vault::load(&dir).unwrap();
    assert!(reloaded.linked_tokens("identity-a").is_empty());
    assert_eq!(reloaded.linked_tokens("identity-b"), vec![token.clone()]);
    assert_eq!(reloaded.pin_value(&token).as_deref(), Some("2222"));
    assert_eq!(
        reloaded.field_value("identity-a", "cnp").as_deref(),
        Some("0012345678901")
    );

    // Delete identity-b entirely: token record and PIN still survive.
    let mut vault = vault::load(&dir).unwrap();
    vault.remove_identity("identity-b");
    vault.save().unwrap();
    let reloaded = vault::load(&dir).unwrap();
    assert!(reloaded.linked_tokens("identity-b").is_empty());
    assert!(reloaded.token_exists(&token));
    assert_eq!(reloaded.pin_value(&token).as_deref(), Some("2222"));
}

/// Token deletion is refused while any link exists; after unlinking the
/// last link it succeeds.
#[test]
fn linked_token_deletion_requires_unlinking_first() {
    let dir = dir_for("guarded");
    let mut vault = vault::load(&dir).unwrap();
    let token = enroll_token(&mut vault, 1);
    vault.link("identity-a", &token).unwrap();
    assert!(matches!(
        vault.remove_token(&token),
        Err(VaultError::TokenLinked)
    ));
    vault.unlink("identity-a", &token).unwrap();
    vault.remove_token(&token).unwrap();
    assert!(!vault.token_exists(&token));
}

/// ID16 fake-port discipline: one wrong PIN attempt at most, then
/// permanent lockout; correct-first succeeds; real authentication is
/// honestly unavailable. The port API itself is the structural protection:
/// `login_once` receives only a PIN string and holds no vault reference,
/// so no login outcome can mutate a stored credential through it. The
/// wired login flow that enforces this discipline end-to-end is 08.04's
/// deliverable and is evidenced there.
#[test]
fn wrong_pin_locks_after_one_attempt_without_credential_mutation() {
    let dir = dir_for("onentry");
    let mut vault = vault::load(&dir).unwrap();
    let token = enroll_token(&mut vault, 1);
    vault.set_pin(&token, "9999").unwrap();
    vault.save().unwrap();
    let before = vault::load(&dir).unwrap().pin_value(&token);

    let mut port = FakeAuthPort::new("9999");
    assert_eq!(port.login_once("0000"), AuthOutcome::WrongPin);
    assert!(port.is_locked());
    assert_eq!(port.attempts(), 1);
    // Even the correct PIN is now refused: locked means locked. The
    // post-lock call is still counted — a retrying caller can never hide
    // behind the lockout.
    assert_eq!(port.login_once("9999"), AuthOutcome::Locked);
    assert_eq!(port.attempts(), 2);
    // Structural separation: the port cannot reach the vault at all, so
    // the credential is trivially unchanged. The end-to-end flow property
    // (failure never deletes) is proven at the wired enforcement point in
    // the 08.04 slice, not here.
    assert_eq!(vault::load(&dir).unwrap().pin_value(&token), before);
    // Correct first attempt succeeds.
    let mut fresh = FakeAuthPort::new("9999");
    assert_eq!(fresh.login_once("9999"), AuthOutcome::Success);
    // Real authentication stays honestly unavailable.
    assert_eq!(RealAuthPort.login_once("9999"), AuthOutcome::Unavailable);
}

/// The public catalog never discloses links, tokens or PIN status:
/// `identity list` output is names and opaque ids only.
#[test]
fn public_listing_discloses_no_token_or_pin_information() {
    let dir = dir_for("opaque");
    // A genuinely listed identity with vault records attached — the
    // listing must show only its name and opaque id.
    let entry = signet::identity::create(&dir, "Personal").unwrap();
    let mut vault = vault::load(&dir).unwrap();
    let token = enroll_token(&mut vault, 1);
    vault.link(&entry.id, &token).unwrap();
    vault.set_pin(&token, "99999999").unwrap();
    vault.save().unwrap();

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(["identity", "list", "--json"])
        .env("SIGNET_TEST_CATALOG_DIR", &dir)
        .output()
        .unwrap();
    let both = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let lowered = both.to_lowercase();
    for forbidden in ["pin", "token", "link", "vault"] {
        assert!(
            !lowered.contains(forbidden),
            "public output leaks {forbidden}-ish key: {both}"
        );
    }
    // The actual secret values must not appear under any benign key name.
    let selector = vault::load(&dir)
        .unwrap()
        .token_summary(&token)
        .map(|(selector, _)| selector)
        .unwrap();
    for secret in ["99999999", &selector, &fp(1), &token] {
        assert!(
            !both.contains(secret),
            "public output leaks secret value: {both}"
        );
    }
}

/// Re-enrolling an already-enrolled token reuses the canonical record and
/// permits the new certificate explicitly rather than duplicating.
#[test]
fn reenrollment_reuses_record_and_extends_certificates() {
    let dir = dir_for("reenroll");
    let mut vault = vault::load(&dir).unwrap();
    let selector = format!("{:064x}", 42u64);
    let first = vault
        .add_token(&selector, "Synthetic Token", &[fp(1)], "user")
        .unwrap();
    assert_eq!(
        vault.token_id_for_selector(&selector).as_deref(),
        Some(first.as_str())
    );
    vault.permit_certificate(&first, &fp(2)).unwrap();
    vault.save().unwrap();
    let reloaded = vault::load(&dir).unwrap();
    let certs = reloaded.token_certificates(&first);
    assert_eq!(certs.len(), 2);
    assert!(certs.contains(&fp(1)) && certs.contains(&fp(2)));
    // Malformed fingerprints are refused.
    let mut vault = vault::load(&dir).unwrap();
    assert!(vault.permit_certificate(&first, "not-hex").is_err());
}

/// Validation rejects malformed token enrollment shapes.
#[test]
fn enrollment_validation_is_strict() {
    let dir = dir_for("strict");
    let mut vault = vault::load(&dir).unwrap();
    // Bad selector shape.
    assert!(vault.add_token("zz", "Provider", &[fp(1)], "user").is_err());
    // Empty certificate set.
    assert!(
        vault
            .add_token(&format!("{:064x}", 1u64), "Provider", &[], "user")
            .is_err()
    );
    // Duplicate certificates in one enrollment.
    assert!(
        vault
            .add_token(
                &format!("{:064x}", 1u64),
                "Provider",
                &[fp(1), fp(1)],
                "user"
            )
            .is_err()
    );
    // Control characters in labels.
    assert!(
        vault
            .add_token(&format!("{:064x}", 1u64), "Pro\nvider", &[fp(1)], "user")
            .is_err()
    );
}
