//! Acceptance evidence for token-held signing-key usage (08.05):
//! supported verified mechanisms only, exact input form preventing
//! double hashing, removal and ambiguous completion as distinct
//! terminal outcomes with no retry, and no private-material export
//! surface (K02/K06).

use signet::signer::{
    FakeSignerPort, Mechanism, RealSignerPort, SignOutcome, SignerPort, sign_challenge,
};

fn digest(seed: u8) -> [u8; 32] {
    [seed; 32]
}

fn sig() -> SignOutcome {
    SignOutcome::Success(vec![0xAA; 64])
}

/// A supported mechanism signs the challenge exactly once with the
/// correctly formed input.
#[test]
fn supported_mechanism_signs_once_with_exact_input_form() {
    let mut port = FakeSignerPort::new(vec![Mechanism::EcdsaSha256], "key-1", sig());
    let outcome = sign_challenge(
        &mut port,
        "token-a",
        "ecdsa",
        Mechanism::EcdsaSha256,
        &digest(7),
        "key-1",
    );
    assert!(matches!(outcome, SignOutcome::Success(_)), "{outcome:?}");
    assert_eq!(port.calls, 1, "exactly one sign invocation");
    // Pre-hash form: the raw 32-byte digest, never rehashed or wrapped.
    assert_eq!(port.inputs[0], digest(7).to_vec());
}

/// DigestInfo mechanisms receive the wrapped form — wrapping applied
/// exactly once in the engine, never doubled.
#[test]
fn digestinfo_wrapping_applied_exactly_once() {
    let mut port = FakeSignerPort::new(vec![Mechanism::RsaPkcs1Sha256], "key-1", sig());
    let outcome = sign_challenge(
        &mut port,
        "token-a",
        "rsa",
        Mechanism::RsaPkcs1Sha256,
        &digest(3),
        "key-1",
    );
    assert!(matches!(outcome, SignOutcome::Success(_)));
    let input = &port.inputs[0];
    // The full RFC 8017 SHA-256 DigestInfo prefix — every byte asserted,
    // including the OID — followed by the digest, exactly once.
    const PREFIX: [u8; 19] = [
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20,
    ];
    let mut expected = PREFIX.to_vec();
    expected.extend_from_slice(&digest(3));
    assert_eq!(input, &expected, "exact input bytes, no deviation");
    assert_eq!(input.len(), 51);
}

/// A mechanism outside the token's reported capabilities never reaches
/// the sign call — zero invocations.
#[test]
fn unsupported_mechanism_never_reaches_token() {
    let mut port = FakeSignerPort::new(vec![Mechanism::EcdsaSha256], "key-1", sig());
    let outcome = sign_challenge(
        &mut port,
        "token-a",
        "ecdsa",
        Mechanism::RsaPkcs1Sha256,
        &digest(1),
        "key-1",
    );
    assert!(matches!(outcome, SignOutcome::MechanismUnsupported));
    assert_eq!(port.calls, 0, "no sign call may happen");
}

/// Key-type mismatch refuses before any token interaction.
#[test]
fn mechanism_key_type_mismatch_refused() {
    let mut port = FakeSignerPort::new(vec![Mechanism::RsaPkcs1Sha256], "key-1", sig());
    let outcome = sign_challenge(
        &mut port,
        "token-a",
        "ecdsa",
        Mechanism::RsaPkcs1Sha256,
        &digest(1),
        "key-1",
    );
    assert!(matches!(outcome, SignOutcome::MechanismUnsupported));
    assert_eq!(port.calls, 0);
}

/// Post-signing association verification: a key identity different from
/// the enrolled binding is a mismatch — replacement stops here.
#[test]
fn foreign_key_signature_is_rejected() {
    let mut port = FakeSignerPort::new(vec![Mechanism::EcdsaSha256], "key-OTHER", sig());
    let outcome = sign_challenge(
        &mut port,
        "token-a",
        "ecdsa",
        Mechanism::EcdsaSha256,
        &digest(5),
        "key-1",
    );
    assert!(matches!(outcome, SignOutcome::KeyMismatch), "{outcome:?}");
}

/// K06: removal is a distinct terminal outcome — reported as
/// token-changed, never collapsed into generic failure, never retried.
#[test]
fn removal_is_distinct_and_terminal() {
    let mut port = FakeSignerPort::new(
        vec![Mechanism::EcdsaSha256],
        "key-1",
        SignOutcome::TokenRemoved,
    );
    let outcome = sign_challenge(
        &mut port,
        "token-a",
        "ecdsa",
        Mechanism::EcdsaSha256,
        &digest(1),
        "key-1",
    );
    assert!(matches!(outcome, SignOutcome::TokenRemoved));
    assert_eq!(port.calls, 1, "no retry after removal");
}

/// K06: ambiguous completion is `unknown` — a retry could double-sign,
/// so none exists anywhere in the flow.
#[test]
fn unknown_completion_is_never_retried() {
    let mut port = FakeSignerPort::new(vec![Mechanism::EcdsaSha256], "key-1", SignOutcome::Unknown);
    let outcome = sign_challenge(
        &mut port,
        "token-a",
        "ecdsa",
        Mechanism::EcdsaSha256,
        &digest(1),
        "key-1",
    );
    assert!(matches!(outcome, SignOutcome::Unknown));
    assert_eq!(port.calls, 1);
}

/// K02 structural property: the port surface has no export operation at
/// all — private material cannot leave the token through this crate.
/// This test pins the surface shape: only signature bytes come back.
#[test]
fn outcome_carries_only_signature_bytes() {
    let mut port = FakeSignerPort::new(vec![Mechanism::EcdsaSha256], "key-1", sig());
    let outcome = sign_challenge(
        &mut port,
        "token-a",
        "ecdsa",
        Mechanism::EcdsaSha256,
        &digest(9),
        "key-1",
    );
    let SignOutcome::Success(bytes) = outcome else {
        panic!("expected success");
    };
    assert_eq!(bytes, vec![0xAA; 64], "signature bytes only");
}

/// Real signing honestly reports unavailable rather than pretending to
/// reach hardware.
#[test]
fn real_signing_is_honestly_unavailable() {
    let mut port = RealSignerPort;
    assert!(port.capabilities().is_empty());
    assert!(matches!(
        port.sign_once(Mechanism::EcdsaSha256, &digest(1)),
        SignOutcome::Unavailable
    ));
}
