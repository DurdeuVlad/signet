//! Acceptance evidence for CMS detached-content verification (slice
//! 04.02, source cases C01/C02/C05/C06): correct content verifies
//! independently, modified or missing content fails, and every signer
//! retains separate integrity and trust results — proven against
//! independent OpenSSL multi-signer fixtures per the interoperability
//! strategy of source case C08.

#![cfg(windows)]

use signet::cms_sign::SyntheticSigner;
use signet::cms_verify::{CmsVerifyError, verify_detached};

/// Minimal base64 decoder for the embedded fixture — no new dependency.
fn base64_decode(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0u32;
    for byte in text.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        };
        acc = (acc << 6) | value as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

/// Detached multi-signer CMS generated once with OpenSSL 3.x — two
/// RSA-2048 self-signed synthetic signers, SHA-256, ten-year validity:
/// `openssl cms -sign -binary -in content -signer a.pem -inkey ak.pem
/// -signer b.pem -inkey bk.pem -outform DER -md sha256`
/// Verifying an OpenSSL artifact through the Windows platform verifier
/// is itself interoperability evidence (source case C08).
const OPENSSL_MULTISIGNER_CMS_B64: &str = concat!(
    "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",
    "s6sbjwhaVUY=",
);
const OPENSSL_CONTENT: &[u8] = b"signet multi-signer c05 evidence content";

fn openssl_fixture() -> Vec<u8> {
    base64_decode(OPENSSL_MULTISIGNER_CMS_B64)
}

fn signed_fixture(content: &[u8]) -> Vec<u8> {
    SyntheticSigner::generate()
        .expect("signer")
        .sign_detached(&[content])
        .expect("signs")
}

/// C01: correct detached content verifies — integrity valid, trust
/// honestly unknown without anchors, never collapsed.
#[test]
fn correct_content_verifies_independently() {
    let content = b"exact detached content bytes";
    let cms = signed_fixture(content);
    let report = verify_detached(&cms, Some(content), &[]).expect("verifies");
    assert_eq!(report.signer_count, 1);
    assert_eq!(report.signers[0].integrity, "valid");
    assert_eq!(report.signers[0].crypto_error, None);
    assert_eq!(report.document_integrity, "valid");
    assert_ne!(report.signers[0].certificate_path, "trusted");
    let fp = report.signers[0]
        .certificate_sha256
        .as_ref()
        .expect("fingerprint");
    assert_eq!(fp.len(), 64);
    use sha2::Digest as _;
    assert_eq!(
        report.content_sha256,
        format!("{:x}", sha2::Sha256::digest(content))
    );
}

/// C02: modified content fails cryptographic verification — the digest
/// comparison inside the platform verifier rejects. Truncated content
/// equally fails: length is part of exactness.
#[test]
fn modified_content_fails() {
    let content = b"original content";
    let cms = signed_fixture(content);
    let report =
        verify_detached(&cms, Some(b"modified content"), &[]).expect("verifies structurally");
    assert_eq!(report.signers[0].integrity, "invalid");
    assert!(
        report.signers[0].crypto_error.is_some(),
        "platform error detail present"
    );
    assert_eq!(report.document_integrity, "invalid");
    let truncated = &content[..content.len() - 1];
    let report = verify_detached(&cms, Some(truncated), &[]).unwrap();
    assert_eq!(report.signers[0].integrity, "invalid");
}

/// C06: missing content is a caller error before any verification
/// attempt; malformed CMS rejects closed.
#[test]
fn missing_content_and_malformed_reject() {
    let cms = signed_fixture(b"content");
    assert_eq!(
        verify_detached(&cms, None, &[]).err().map(|e| e.reason()),
        Some("cms-content-missing")
    );
    assert_eq!(
        verify_detached(&cms, Some(&[]), &[])
            .err()
            .map(|e| e.reason()),
        Some("cms-content-missing"),
        "empty content is missing content — never a vacuous verify"
    );
    assert_eq!(
        verify_detached(b"garbage", Some(b"x"), &[])
            .err()
            .map(|e| e.reason()),
        Some("cms-malformed")
    );
    let _ = CmsVerifyError::Malformed;
}

/// C05: multiple signers in one message — every signer verified, none
/// skipped, distinct identities, conservative aggregate. The fixture is
/// an independent OpenSSL artifact: cross-tool agreement that the
/// message carries exactly two valid signers over the exact content.
#[test]
fn multiple_signers_preserve_separate_results() {
    let cms = openssl_fixture();
    // Cross-check: the embedded content really is what the signers signed.
    let report = verify_detached(&cms, Some(OPENSSL_CONTENT), &[]).expect("verifies");
    assert_eq!(report.signer_count, 2, "both OpenSSL signers decoded");
    assert_eq!(report.signers.len(), 2, "no unchecked signer skipped");
    assert_eq!(report.signers[0].signer_index, 0);
    assert_eq!(report.signers[1].signer_index, 1);
    assert_eq!(report.signers[0].integrity, "valid");
    assert_eq!(report.signers[1].integrity, "valid");
    assert_eq!(report.document_integrity, "valid");
    let fp_a = report.signers[0].certificate_sha256.clone().expect("fp a");
    let fp_b = report.signers[1].certificate_sha256.clone().expect("fp b");
    assert_ne!(fp_a, fp_b, "independent signer identities");

    // Modified content invalidates BOTH signers — entries stay reported
    // rather than dropped, and the aggregate turns conservative.
    let tampered = verify_detached(&cms, Some(b"other content"), &[]).unwrap();
    assert_eq!(
        tampered.signers.len(),
        2,
        "even invalid signers are reported, not dropped"
    );
    assert_eq!(tampered.signers[0].integrity, "invalid");
    assert_eq!(tampered.signers[1].integrity, "invalid");
    assert_eq!(tampered.document_integrity, "invalid");
}

/// C05 mixed trust: anchoring only signer zero's certificate leaves the
/// other signer untrusted — trust is evaluated per signer with
/// per-signer inputs, never collapsed into a uniform answer.
#[test]
fn mixed_trust_stays_per_signer() {
    let cms = openssl_fixture();
    // No anchors: neither signer trusted.
    let untrusted = verify_detached(&cms, Some(OPENSSL_CONTENT), &[]).unwrap();
    assert_ne!(untrusted.signers[0].certificate_path, "trusted");
    assert_ne!(untrusted.signers[1].certificate_path, "trusted");

    // Anchor ONLY signer zero's certificate, extracted from the message.
    let (signer0_cert, _) =
        signet::certchain::signer_and_certificates_for(&cms, 0).expect("signer0 cert");
    let anchored = verify_detached(&cms, Some(OPENSSL_CONTENT), &[signer0_cert]).unwrap();
    assert_eq!(anchored.signers[0].integrity, "valid");
    assert_eq!(anchored.signers[1].integrity, "valid");
    assert_eq!(
        anchored.signers[0].certificate_path, "trusted",
        "anchored self-signed signer chains to itself as the explicit anchor"
    );
    assert_eq!(
        anchored.signers[1].certificate_path, "untrusted",
        "the other signer must not inherit trust — mixed status preserved"
    );
    assert!(
        anchored.signers[1]
            .certificate_path_reasons
            .iter()
            .any(|r| r.contains("anchor")),
        "untrusted verdict carries its reason"
    );
}
