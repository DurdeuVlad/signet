//! Acceptance evidence for identity-bound token selection (slice
//! 15.04): identity, token and certificate must match the approved
//! link — strict per-element verification, exact divergence naming.

use signet::link_verify::{ApprovedLink, ObservedState, fingerprint_matches, resolve_link};

fn approved() -> ApprovedLink {
    ApprovedLink {
        identity_id: "identity-1".into(),
        token_identifier: "token-serial-abc".into(),
        certificate_sha256: "aa".repeat(32),
    }
}

fn exact() -> (String,) {
    ("aa".repeat(32),)
}

fn observed<'a>(hex: &'a str, id: &'a str, token: &'a str) -> ObservedState<'a> {
    ObservedState {
        identity_id: id,
        token_identifier: token,
        certificate_sha256: hex,
    }
}

/// Exact tuple holds; every single-element divergence rejects with the
/// exact element named.
#[test]
fn strict_per_element_verification() {
    let (hex,) = exact();
    let good = observed(&hex, "identity-1", "token-serial-abc");
    assert!(
        resolve_link(&approved(), &good).link_holds,
        "exact match holds"
    );

    let wrong_identity = observed(&hex, "identity-2", "token-serial-abc");
    let resolution = resolve_link(&approved(), &wrong_identity);
    assert!(!resolution.link_holds);
    assert_eq!(
        resolution.divergences,
        vec!["identity-mismatch"],
        "exact element named"
    );

    let wrong_token = observed(&hex, "identity-1", "other-token");
    assert_eq!(
        resolve_link(&approved(), &wrong_token).divergences,
        vec!["token-mismatch"]
    );

    let wrong = "bb".repeat(32);
    let wrong_cert = observed(&wrong, "identity-1", "token-serial-abc");
    assert_eq!(
        resolve_link(&approved(), &wrong_cert).divergences,
        vec!["certificate-mismatch"]
    );

    // Multiple divergences ALL reported — no short-circuit hiding.
    let wronghex = "cc".repeat(32);
    let all_wrong = observed(&wronghex, "x", "y");
    assert_eq!(resolve_link(&approved(), &all_wrong).divergences.len(), 3);
}

/// Resolution never relinks, never accesses tokens — structural.
#[test]
fn resolution_is_inert() {
    let (hex,) = exact();
    let good = observed(&hex, "identity-1", "token-serial-abc");
    let resolution = resolve_link(&approved(), &good);
    assert!(!resolution.relink_attempted);
    assert!(!resolution.token_accessed);
}

/// Fingerprint normalization: hex case is presentation, not identity —
/// but length divergence is mismatch, never truncation-tolerant.
#[test]
fn fingerprint_normalization_is_exact() {
    let lower = "aa".repeat(32);
    let upper = "AA".repeat(32);
    assert!(fingerprint_matches(&lower, &upper), "case is presentation");
    assert!(
        !fingerprint_matches(&lower, &"aa".repeat(31)),
        "length exact"
    );
    assert!(
        !fingerprint_matches(&lower, &"ab".repeat(32)),
        "content exact"
    );
}
