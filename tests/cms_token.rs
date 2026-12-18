//! End-to-end evidence for token-keyed CMS construction: the manually
//! assembled envelope is verified through the crate's own native-backed
//! verifier. The test port produces real RSA signatures with the
//! synthetic key — the exact mathematical operation the token performs —
//! so native verification proves byte-level envelope correctness, not a
//! mock of it.

#![cfg(windows)]

use signet::cms_sign::SyntheticSigner;
use signet::cms_token::sign_detached_token;
use signet::signer::{Mechanism, SignOutcome, SignerPort};

/// A SignerPort backed by the synthetic CAPI key: performs the identical
/// RSASSA-PKCS1-v1_5 operation the token would, so the assembled CMS is
/// cryptographically real and natively verifiable.
struct SyntheticPort {
    signer: SyntheticSigner,
    key_id: String,
}

impl SignerPort for SyntheticPort {
    fn capabilities(&mut self) -> Vec<Mechanism> {
        vec![Mechanism::RsaPkcs1Sha256]
    }

    fn sign_once(&mut self, mechanism: Mechanism, input: &[u8]) -> SignOutcome {
        if mechanism != Mechanism::RsaPkcs1Sha256 {
            return SignOutcome::MechanismUnsupported;
        }
        // Engine contract: input is DigestInfo-wrapped — the digest is
        // the trailing 32 bytes. The CAPI primitive signs exactly that
        // digest, producing the identical bytes raw token RSA would.
        if input.len() != 51 {
            return SignOutcome::Unknown;
        }
        let digest: [u8; 32] = input[19..].try_into().expect("32 trailing bytes");
        match self.signer.sign_digest_rsa(&digest) {
            Ok(signature) => SignOutcome::Success(signature),
            Err(_) => SignOutcome::Unknown,
        }
    }

    fn signed_key_id(&self) -> Option<String> {
        Some(self.key_id.clone())
    }
}

fn fingerprint(signer: &SyntheticSigner) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(signer.certificate_der().expect("cert der"))
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn epoch_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

/// The decisive proof: a token-keyed detached CMS verifies VALID through
/// the native-backed verifier — the manual assembly is byte-correct.
#[test]
fn token_keyed_cms_verifies_valid_natively() {
    let signer = SyntheticSigner::generate().expect("synthetic signer");
    let cert_der = signer.certificate_der().expect("cert der");
    let key_id = fingerprint(&signer);
    let mut port = SyntheticPort {
        signer,
        key_id: key_id.clone(),
    };
    let first = b"first byte-range segment of a test document".as_slice();
    let second = b"second byte-range segment".as_slice();
    let cms = sign_detached_token(&mut port, &[first, second], &cert_der, epoch_now(), &key_id)
        .expect("assembly succeeds");
    // Detached verification over the exact concatenated content.
    let mut content = first.to_vec();
    content.extend_from_slice(second);
    let verification =
        signet::cms_verify::verify_detached(&cms, Some(&content), &[]).expect("verifier parses");
    assert_eq!(verification.signer_count, 1, "exactly one signer");
    assert_eq!(
        verification.document_integrity, "valid",
        "native verification must accept the assembly: {verification:?}"
    );
}

/// Tampered content must verify INVALID — the messageDigest binding is
/// real, not decorative.
#[test]
fn tampered_content_verifies_invalid() {
    let signer = SyntheticSigner::generate().expect("synthetic signer");
    let cert_der = signer.certificate_der().expect("cert der");
    let key_id = fingerprint(&signer);
    let mut port = SyntheticPort {
        signer,
        key_id: key_id.clone(),
    };
    let content_bytes = b"original content bytes";
    let cms = sign_detached_token(
        &mut port,
        &[content_bytes.as_slice()],
        &cert_der,
        epoch_now(),
        &key_id,
    )
    .expect("assembly succeeds");
    let verification =
        signet::cms_verify::verify_detached(&cms, Some(b"tampered content bytez"), &[])
            .expect("verifier parses");
    assert_eq!(
        verification.document_integrity, "invalid",
        "tampered content must not verify"
    );
}

/// A mismatched key binding refuses emission: the engine's association
/// check fires before any envelope is assembled.
#[test]
fn key_mismatch_refuses_emission() {
    let signer = SyntheticSigner::generate().expect("synthetic signer");
    let cert_der = signer.certificate_der().expect("cert der");
    let mut port = SyntheticPort {
        signer,
        key_id: "aa".repeat(32),
    };
    let outcome = sign_detached_token(
        &mut port,
        &[b"content".as_slice()],
        &cert_der,
        epoch_now(),
        "bb".repeat(32).as_str(),
    );
    assert!(
        matches!(outcome, Err(signet::cms_token::CmsTokenError::KeyMismatch)),
        "mismatch must refuse: {outcome:?}"
    );
}
