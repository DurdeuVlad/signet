//! Acceptance evidence for certificate comparison after a renewal
//! (slice 09.04, case R06): synthetic old and replacement certificates
//! display changed fingerprints, validity and identity fields; the
//! comparison is inert — it can neither replace a signing identity nor
//! delete anything.

#![cfg(windows)]

use signet::cert_compare::{CompareError, compare_certificates};
use signet::cms_sign::SyntheticSigner;

fn two_certificates() -> (Vec<u8>, Vec<u8>) {
    let old = SyntheticSigner::generate().expect("old identity");
    // Certificate validity uses second precision: a renewal moments
    // later legitimately shows shifted validity endpoints — but only if
    // the generation instants actually cross a second boundary.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let new = SyntheticSigner::generate().expect("replacement identity");
    (
        old.certificate_der().expect("old der"),
        new.certificate_der().expect("new der"),
    )
}

/// R06: distinct synthetic identities show every public difference —
/// fingerprint, serial, validity endpoints — with inertness asserted.
#[test]
fn replacement_certificate_displays_public_differences() {
    let (old_der, new_der) = two_certificates();
    let report = compare_certificates(&old_der, &new_der).expect("compares");
    assert!(
        report.certificates_differ,
        "distinct keys are distinct certificates"
    );
    let fields: Vec<&str> = report.differences.iter().map(|d| d.field).collect();
    assert!(fields.contains(&"sha256"), "fingerprint change displayed");
    assert!(fields.contains(&"serial_hex"), "serial change displayed");
    // Validity endpoints differ at least by generation instant.
    assert!(
        fields.contains(&"not_before_epoch") || fields.contains(&"not_after_epoch"),
        "validity difference displayed"
    );
    // Identity-visible change: subject/serial divergence is surfaced.
    assert!(
        report.identity_visible_change,
        "key/serial change is visible"
    );
    // Inertness: nothing replaced, nothing deleted, nothing written.
    assert!(!report.signing_identity_replaced);
    assert!(!report.old_certificate_deleted);
    assert!(!report.persistent_write);
    assert!(!report.token_session);
}

/// A comparison against itself is honestly no-change — the report can
/// never celebrate a renewal that did not happen.
#[test]
fn identical_certificates_report_no_change() {
    let (old_der, _) = two_certificates();
    let report = compare_certificates(&old_der, &old_der.clone()).expect("compares");
    assert!(
        !report.certificates_differ,
        "same bytes are the same certificate"
    );
    assert!(report.differences.is_empty(), "no fabricated differences");
    assert!(!report.validity_extended);
    assert!(!report.identity_visible_change);
}

/// Garbage input rejects rather than fabricating a comparison.
#[test]
fn malformed_input_rejects() {
    let (old_der, _) = two_certificates();
    assert_eq!(
        compare_certificates(&old_der, b"not a certificate").expect_err("must reject"),
        CompareError::CertificateMalformed
    );
    assert_eq!(
        compare_certificates(&[], &old_der).expect_err("empty rejects"),
        CompareError::CertificateMalformed
    );
}

/// Structural inertness: the module holds no deletion, replacement,
/// store or token machinery at all.
#[test]
fn comparison_is_structurally_inert() {
    let source =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/cert_compare.rs"))
            .unwrap();
    for forbidden in [
        "remove_file",
        "CertDelete",
        "CertAdd",
        "CertOpenStore",
        "CryptAcquireContext",
        "std::fs::write",
    ] {
        assert!(
            !source.contains(forbidden),
            "module holds no {forbidden} machinery"
        );
    }
}
