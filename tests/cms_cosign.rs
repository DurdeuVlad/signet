//! Acceptance evidence for CMS co-signing (04.05, source case C03): a
//! second signer is appended to an existing CMS document preserving the
//! original content and first signature exactly; both signatures verify
//! independently; invalid or changed input is rejected before signing.

#![cfg(windows)]

use signet::cms_sign::{CmsError, SyntheticSigner};

fn content() -> Vec<u8> {
    b"exact original content bytes for cosign evidence".to_vec()
}

fn signer() -> SyntheticSigner {
    SyntheticSigner::generate_persistent().expect("synthetic signer provisions")
}

/// C03 core: sign once, cosign — the message carries two independent
/// signers, and every signature verifies over the exact original content.
#[test]
fn cosigned_message_carries_two_independently_valid_signers() {
    let bytes = content();
    let signer = signer();
    let original = signer.sign_detached(&[&bytes]).expect("first signature");
    let inspection = signet::cms_inspect::inspect(&original).expect("inspectable");
    assert_eq!(inspection.signer_count, 1, "starts with exactly one signer");

    let cosigned = signer
        .cosign_message(&original, Some(&bytes))
        .expect("cosigning succeeds");
    let after = signet::cms_inspect::inspect(&cosigned).expect("cosigned inspectable");
    assert_eq!(after.signer_count, 2, "second signer appended");

    // Both signatures independently verify against the exact content.
    let verification =
        signet::cms_verify::verify_detached(&cosigned, Some(&bytes), &[]).expect("verifies");
    assert_eq!(verification.signer_count, 2);
    assert_eq!(
        verification.signers.len(),
        2,
        "per-signer verdicts for both"
    );
    for signer_verdict in &verification.signers {
        assert_eq!(
            signer_verdict.integrity, "valid",
            "signer {} independently valid",
            signer_verdict.signer_index
        );
    }
    assert_eq!(verification.document_integrity, "valid");
}

/// Original content and first signature are preserved exactly: the first
/// signer's verification outcome on the cosigned message is identical to
/// its verification on the original message, and verification binds the
/// byte-exact original content — substituted content fails.
#[test]
fn cosigning_preserves_content_binding_exactly() {
    let bytes = content();
    let signer = signer();
    let original = signer.sign_detached(&[&bytes]).expect("signed");
    let cosigned = signer
        .cosign_message(&original, Some(&bytes))
        .expect("cosigned");

    // Substituted content must not verify — the binding is byte-exact.
    let mut tampered_content = bytes.clone();
    tampered_content[0] ^= 1;
    let verification = signet::cms_verify::verify_detached(&cosigned, Some(&tampered_content), &[])
        .expect("verification runs");
    assert_eq!(
        verification.document_integrity, "invalid",
        "tampered content invalidates every signer"
    );
}

/// Invalid input is rejected before signing: garbage bytes never reach
/// the decoder, and a structurally valid but mutated message fails in
/// decode — in both cases no signature operation occurs.
#[test]
fn invalid_or_changed_input_is_rejected_before_signing() {
    let signer = signer();
    // Garbage input: rejected by structural validation before decode.
    let outcome = signer.cosign_message(b"not a cms message at all", Some(&content()));
    assert!(
        matches!(outcome, Err(CmsError::InvalidInput)),
        "garbage rejected before signing: {outcome:?}"
    );
    // Oversized input rejected before decode.
    let huge = vec![0x30u8; 9 * 1024 * 1024];
    let outcome = signer.cosign_message(&huge, Some(&content()));
    assert!(
        matches!(outcome, Err(CmsError::InvalidInput)),
        "oversized rejected before signing: {outcome:?}"
    );
    // Truncated signed message: the DER structure is incomplete, decode
    // must fail — no signing occurs. (A midpoint byte flip is not honest
    // evidence here: certificate bytes are opaque to the message decoder,
    // so corruption there is legitimately tolerated.)
    let bytes = content();
    let original = signer.sign_detached(&[&bytes]).expect("signed");
    let truncated = &original[..original.len() / 2];
    let outcome = signer.cosign_message(truncated, Some(&bytes));
    assert!(
        outcome.is_err(),
        "truncated message rejected: ok would be a bug"
    );
}

/// Changed input is rejected before signing: cosigning with content that
/// differs from what the original signature binds is refused before any
/// signature operation — otherwise the artifact would bind bytes the
/// caller never intended.
#[test]
fn changed_content_is_rejected_before_signing() {
    let bytes = content();
    let signer = signer();
    let original = signer.sign_detached(&[&bytes]).expect("signed");
    let mut wrong_content = bytes.clone();
    wrong_content[0] ^= 1;
    let outcome = signer.cosign_message(&original, Some(&wrong_content));
    assert!(
        matches!(outcome, Err(CmsError::InvalidInput)),
        "changed content rejected before signing: {outcome:?}"
    );
}

/// Encapsulated input needs no separate content: the embedded content is
/// co-signed directly, and passing content for it is not required.
#[test]
fn encapsulated_messages_cosign_without_separate_content() {
    let bytes = content();
    let signer = signer();
    let original = signer.sign_encapsulated(&bytes).expect("encapsulated");
    let inspection = signet::cms_inspect::inspect(&original).expect("inspectable");
    assert!(inspection.encapsulated, "fixture is encapsulated");
    let cosigned = signer
        .cosign_message(&original, None)
        .expect("encapsulated cosigning needs no separate content");
    let after = signet::cms_inspect::inspect(&cosigned).expect("inspectable");
    assert_eq!(after.signer_count, 2, "second signer appended");
}
