//! Acceptance evidence for 15.04 identity-bound token resolution
//! (source cases ID18, ID19, ID20). Synthetic fixtures throughout — no
//! real PIN, identity value or private key exists in this repository.

#![cfg(windows)]

use signet::resolve::{ApprovedBinding, ObservedToken, ResolveFailure, TokenCallGuard, resolve};
use signet::vault;

fn directory(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("signet-resolve-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

const SELECTOR: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const CERT: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

/// One enrolled token linked to one identity; returns (vault, binding).
fn approved_fixture(dir: &std::path::Path) -> (vault::Vault, ApprovedBinding) {
    let mut vault = vault::load(dir).unwrap();
    let token_id = vault
        .add_token(SELECTOR, "fixture-provider", &[CERT.to_string()], "user")
        .unwrap();
    vault.set_field("identity-a", "cnp", "synthetic").unwrap();
    vault.link("identity-a", &token_id).unwrap();
    vault.save().unwrap();
    let vault = vault::load(dir).unwrap();
    let binding = ApprovedBinding {
        identity_id: "identity-a".into(),
        token_id: token_id.clone(),
        certificate_sha256: CERT.into(),
        vault_revision: vault.revision(),
    };
    (vault, binding)
}

fn present() -> Vec<ObservedToken> {
    vec![ObservedToken {
        selector: SELECTOR.into(),
        certificate_sha256: CERT.into(),
    }]
}

/// ID18 — the happy path plus both rejection shapes: a token linked only
/// to another identity, and a certificate outside the approved set. Every
/// rejection fires inside pure validation, before any token interaction.
#[test]
fn id18_link_and_certificate_must_match_approval() {
    let dir = directory("id18");
    let (vault, binding) = approved_fixture(&dir);

    // Approved triplet resolves.
    let resolution = resolve(&vault, &binding, &present()).expect("approved binding resolves");
    assert_eq!(resolution.identity_id, "identity-a");
    assert_eq!(resolution.token_id, binding.token_id);

    // Identity without the link: never inferred from anything else.
    let mut wrong_identity = binding.clone();
    wrong_identity.identity_id = "identity-never-linked".into();
    assert_eq!(
        resolve(&vault, &wrong_identity, &present()),
        Err(ResolveFailure::LinkNotApproved),
        "an unlinked identity rejects even though the token exists"
    );

    // Certificate differing from the approved plan — even one the token
    // technically serves — rejects: approval is explicit, not inferred.
    let mut wrong_cert = binding.clone();
    wrong_cert.certificate_sha256 =
        "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".into();
    assert_eq!(
        resolve(&vault, &wrong_cert, &present()),
        Err(ResolveFailure::CertificateNotApproved)
    );

    // Hardware presenting a different certificate than approved rejects.
    let foreign = vec![ObservedToken {
        selector: SELECTOR.into(),
        certificate_sha256: "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
            .into(),
    }];
    assert_eq!(
        resolve(&vault, &binding, &foreign),
        Err(ResolveFailure::CertificateNotApproved)
    );

    // Approved hardware absent entirely.
    assert_eq!(
        resolve(&vault, &binding, &[]),
        Err(ResolveFailure::TokenNotPresent)
    );
}

/// ID19 — mutation before approval invalidates the plan; the guard blocks
/// cross-process mutation through the token call.
#[test]
fn id19_mutation_invalidates_and_guard_blocks_writers() {
    let dir = directory("id19");
    let (mut vault, binding) = approved_fixture(&dir);

    // Any write after approval — here an unlink — bumps the revision and
    // invalidates the binding even if the same link is later restored.
    vault.unlink("identity-a", &binding.token_id).unwrap();
    vault.save().unwrap();
    let mutated = vault::load(&dir).unwrap();
    assert_ne!(mutated.revision(), binding.vault_revision);
    assert_eq!(
        resolve(&mutated, &binding, &present()),
        Err(ResolveFailure::VaultMutatedSinceApproval),
        "post-approval mutation invalidates before token use"
    );

    // The guard holds the vault write lock for the token call's lifetime:
    // a concurrent mutation attempt in this process or another cannot
    // proceed while the guard lives.
    let guard = TokenCallGuard::acquire(&dir).expect("guard acquires");
    let second = TokenCallGuard::acquire(&dir);
    assert!(
        second.is_err(),
        "a second writer acquisition must fail while the guard lives"
    );
    drop(guard);
    assert!(
        TokenCallGuard::acquire(&dir).is_ok(),
        "the lock releases with the guard"
    );

    // A disconnected outcome is never retried — there is no retry surface
    // in the resolution API at all: resolution is a pure one-shot decision.
}

/// The structural composition: guard acquisition, vault load and
/// resolution happen inside one critical section, so no mutation window
/// exists between validation and the token call the guard protects.
#[test]
fn id19_resolve_under_guard_closes_the_mutation_window() {
    use signet::resolve::resolve_under_guard;
    let dir = directory("id19-guard");
    let (vault, binding) = approved_fixture(&dir);
    drop(vault);

    let (resolution, guard) = resolve_under_guard(&dir, &binding, &present())
        .expect("approved binding resolves under the guard");
    assert_eq!(resolution.token_id, binding.token_id);
    // While the guard lives, no writer can mutate — the resolution and the
    // upcoming token call observe one consistent vault state.
    assert!(
        TokenCallGuard::acquire(&dir).is_err(),
        "the composition's guard excludes writers"
    );
    drop(guard);
}

/// ID20 — duplicated observable selectors reject closed; identity-bound
/// requests cannot become standalone because no standalone shape exists.
#[test]
fn id20_ambiguous_selector_rejects_closed() {
    let dir = directory("id20");
    let (vault, binding) = approved_fixture(&dir);

    // Two observable tokens presenting the enrolled selector — cloned or
    // duplicated — is ambiguity, never a coin flip.
    let duplicated = vec![
        ObservedToken {
            selector: SELECTOR.into(),
            certificate_sha256: CERT.into(),
        },
        ObservedToken {
            selector: SELECTOR.into(),
            certificate_sha256: CERT.into(),
        },
    ];
    assert_eq!(
        resolve(&vault, &binding, &duplicated),
        Err(ResolveFailure::AmbiguousSelector),
        "cloned selectors reject rather than guessing"
    );

    // A foreign selector alongside the genuine one is not ambiguity: the
    // enrolled selector still matches exactly once.
    let mixed = vec![
        ObservedToken {
            selector: "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".into(),
            certificate_sha256: CERT.into(),
        },
        ObservedToken {
            selector: SELECTOR.into(),
            certificate_sha256: CERT.into(),
        },
    ];
    assert!(
        resolve(&vault, &binding, &mixed).is_ok(),
        "unrelated hardware does not disturb the exact match"
    );

    // Structural no-downgrade evidence: the resolution surface accepts
    // only ApprovedBinding — there is no standalone request type, no
    // fallback parameter and no downgrade path to test because none can
    // be constructed. This is a type-level guarantee, stated honestly.
}
