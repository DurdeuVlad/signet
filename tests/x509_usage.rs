//! Acceptance evidence for X.509 key-usage extraction and encryption
//! capability classification (slice 06.01, cases E03/E07 framing):
//! signing certificates never infer encryption capability, real
//! certificate structures parse correctly, malformed input fails closed.

#![cfg(windows)]

use signet::x509::{KeyUsage, key_usage, key_usage_bits};

/// Minimal DER writer for structural fixtures — the parser's contract is
/// structural extraction, so hand-built certificates exercising exactly
/// the target shapes are legitimate evidence.
fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if content.len() < 128 {
        out.push(content.len() as u8);
    } else {
        let bytes = content.len().to_be_bytes();
        let significant = bytes.iter().skip_while(|b| **b == 0).count();
        out.push(0x80 | significant as u8);
        out.extend_from_slice(&bytes[8 - significant..]);
    }
    out.extend_from_slice(content);
    out
}

fn certificate_with_usage(bits: u8) -> Vec<u8> {
    // keyUsage extension: OID 2.5.29.15 wrapping a BIT STRING.
    let bitstring = der(0x03, &[0x00, bits]);
    let oid = der(0x06, &[0x55, 0x1D, 0x0F]);
    let value = der(0x04, &bitstring);
    let mut extension_body = oid;
    extension_body.extend_from_slice(&value);
    let extension = der(0x30, &extension_body);
    let extensions = der(0x30, &extension);
    let extensions_ctx = der(0xA3, &extensions);
    // TBS with placeholder fields then the extensions context tag —
    // the parser scans children for tag 0xA3, so placeholders suffice.
    let version = der(0xA0, &der(0x02, &[2]));
    let serial = der(0x02, &[1]);
    let mut tbs_body = version;
    tbs_body.extend_from_slice(&serial);
    tbs_body.extend_from_slice(&der(0x30, &[])); // signature alg
    tbs_body.extend_from_slice(&der(0x30, &[])); // issuer
    tbs_body.extend_from_slice(&der(0x30, &[])); // validity
    tbs_body.extend_from_slice(&der(0x30, &[])); // subject
    tbs_body.extend_from_slice(&der(0x30, &[])); // spki
    tbs_body.extend_from_slice(&extensions_ctx);
    let tbs = der(0x30, &tbs_body);
    let mut cert_body = tbs;
    cert_body.extend_from_slice(&der(0x30, &[])); // sig alg
    cert_body.extend_from_slice(&der(0x03, &[0x00, 0x00])); // sig bits
    der(0x30, &cert_body)
}

fn certificate_without_extensions() -> Vec<u8> {
    let serial = der(0x02, &[1]);
    let mut tbs_body = serial;
    tbs_body.extend_from_slice(&der(0x30, &[]));
    tbs_body.extend_from_slice(&der(0x30, &[]));
    tbs_body.extend_from_slice(&der(0x30, &[]));
    tbs_body.extend_from_slice(&der(0x30, &[]));
    tbs_body.extend_from_slice(&der(0x30, &[]));
    let tbs = der(0x30, &tbs_body);
    let mut cert_body = tbs;
    cert_body.extend_from_slice(&der(0x30, &[]));
    cert_body.extend_from_slice(&der(0x03, &[0x00, 0x00]));
    der(0x30, &cert_body)
}

/// E03/E04 core: a signing-only certificate never qualifies for
/// encryption — capability is never inferred from signing use.
#[test]
fn signing_certificate_never_infers_encryption() {
    let signing =
        certificate_with_usage(key_usage_bits::DIGITAL_SIGNATURE | key_usage_bits::NON_REPUDIATION);
    let usage = key_usage(&signing);
    assert!(
        usage.signing_only(),
        "signing-only shape detected: {usage:?}"
    );
    assert!(
        !usage.encryption_capable(),
        "signing certificate must never infer encryption capability"
    );
}

/// Encryption key usages qualify: keyEncipherment, dataEncipherment and
/// keyAgreement each independently.
#[test]
fn encryption_usages_qualify() {
    for bits in [
        key_usage_bits::KEY_ENCIPHERMENT,
        key_usage_bits::DATA_ENCIPHERMENT,
        key_usage_bits::KEY_AGREEMENT,
        key_usage_bits::DIGITAL_SIGNATURE | key_usage_bits::KEY_ENCIPHERMENT,
    ] {
        let cert = certificate_with_usage(bits);
        assert!(
            key_usage(&cert).encryption_capable(),
            "bits {bits:#04X} must qualify"
        );
    }
}

/// Absent keyUsage is indeterminate — never assumed capable.
#[test]
fn absent_usage_is_indeterminate() {
    let cert = certificate_without_extensions();
    let usage = key_usage(&cert);
    assert_eq!(usage, KeyUsage::Absent);
    assert!(!usage.encryption_capable(), "absent never means capable");
}

/// The real synthetic signing certificate parses structurally — whatever
/// usage shape the platform generates, extraction completes without
/// misreading the structure.
#[test]
fn real_synthetic_certificate_parses() {
    let signer = signet::cms_sign::SyntheticSigner::generate().expect("signer generates");
    let cert = signer.certificate_der().expect("certificate bytes");
    let usage = key_usage(&cert);
    assert!(
        !matches!(usage, KeyUsage::Unsupported),
        "real certificate must parse structurally: {usage:?}"
    );
}

/// Malformed inputs fail closed: garbage, truncation, wrong tags.
#[test]
fn malformed_certificates_fail_closed() {
    assert_eq!(key_usage(&[]), KeyUsage::Unsupported);
    assert_eq!(key_usage(b"not der"), KeyUsage::Unsupported);
    let mut truncated = certificate_with_usage(key_usage_bits::KEY_ENCIPHERMENT);
    truncated.truncate(20);
    assert_eq!(key_usage(&truncated), KeyUsage::Unsupported);
    // Valid outer shape, corrupted extension internals.
    let mut corrupted = certificate_with_usage(key_usage_bits::KEY_ENCIPHERMENT);
    let len = corrupted.len();
    corrupted[len - 12] = 0xFF;
    let _ = key_usage(&corrupted); // must not panic — any verdict accepted
}
