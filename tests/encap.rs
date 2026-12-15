//! Acceptance evidence for envelope and token encryption capability
//! establishment (slice 06.01, cases E03/E07/E08 framing): profile
//! honesty, key-usage-driven fitness, token key discovery.

#![cfg(windows)]

use signet::encap::{
    CertificateEncryptionFitness, FakeDiscoveryPort, ProfileSupport, TokenEncryptionKey,
    certificate_fitness, establish, profiles,
};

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
    use signet::x509::key_usage_bits as _bits;
    let _ = _bits::DIGITAL_SIGNATURE;
    let bitstring = der(0x03, &[0x00, bits]);
    let oid = der(0x06, &[0x55, 0x1D, 0x0F]);
    let value = der(0x04, &bitstring);
    let mut extension_body = oid;
    extension_body.extend_from_slice(&value);
    let extension = der(0x30, &extension_body);
    let extensions = der(0x30, &extension);
    let extensions_ctx = der(0xA3, &extensions);
    let version = der(0xA0, &der(0x02, &[2]));
    let serial = der(0x02, &[1]);
    let mut tbs_body = version;
    tbs_body.extend_from_slice(&serial);
    for _ in 0..5 {
        tbs_body.extend_from_slice(&der(0x30, &[]));
    }
    tbs_body.extend_from_slice(&extensions_ctx);
    let tbs = der(0x30, &tbs_body);
    let mut cert_body = tbs;
    cert_body.extend_from_slice(&der(0x30, &[]));
    cert_body.extend_from_slice(&der(0x03, &[0x00, 0x00]));
    der(0x30, &cert_body)
}

/// The central honesty rule: the signing certificate never infers
/// encryption capability, encryption usage certificates are fit.
#[test]
fn certificate_fitness_follows_usage_never_inference() {
    use signet::x509::key_usage_bits as bits;
    let signing = certificate_with_usage(bits::DIGITAL_SIGNATURE | bits::NON_REPUDIATION);
    assert_eq!(
        certificate_fitness(&signing),
        CertificateEncryptionFitness::SigningOnly,
        "a signing certificate is explicitly unfit — never inferred"
    );
    let encryption = certificate_with_usage(bits::KEY_ENCIPHERMENT);
    assert_eq!(
        certificate_fitness(&encryption),
        CertificateEncryptionFitness::Fit
    );
    let key_agreement = certificate_with_usage(bits::KEY_AGREEMENT);
    assert_eq!(
        certificate_fitness(&key_agreement),
        CertificateEncryptionFitness::Fit
    );
    assert_eq!(
        certificate_fitness(b"garbage"),
        CertificateEncryptionFitness::Unsupported
    );
}

/// E03/E07 honesty: the vendor envelope profile reports unsupported
/// pending wire-format evidence — never a guessed format.
#[test]
fn digisigner_profile_is_honestly_unsupported() {
    let registry = profiles();
    let digisigner = registry
        .iter()
        .find(|p| p.name() == "digisign-compatible")
        .expect("profile registered");
    assert!(
        !digisigner.supported(),
        "vendor envelope is unsupported until fixtures establish the format"
    );
    assert!(digisigner.note().contains("unsupported"));
    // The modern authenticated profile is the supported path.
    let authenticated = registry
        .iter()
        .find(|p| p.name() == "cms-authenticated")
        .unwrap();
    assert!(authenticated.supported());
    assert_eq!(registry.len(), 2, "exactly the honest registry");
    let _ = ProfileSupport::DigisignerCompatible;
}

/// Token encryption-key discovery through the instrumented port:
/// keys with declared mechanisms count; empty-mechanism keys do not.
#[test]
fn capability_report_reflects_discovery() {
    let key = TokenEncryptionKey {
        key_id: "enc-key-1".into(),
        mechanisms: vec!["rsa-oaep-sha256".into()],
    };
    let mut port = FakeDiscoveryPort::new(vec![key.clone()]);
    let report = establish(&mut port);
    assert!(report.encryption_key_present);
    assert_eq!(report.token_keys, vec![key]);
    assert_eq!(port.invocations, 1, "exactly one discovery call");
    assert!(
        report.environment_note.contains("unverified"),
        "real-token status honestly disclosed"
    );

    // A key with no mechanisms is not a usable encryption key.
    let bare = TokenEncryptionKey {
        key_id: "bare".into(),
        mechanisms: vec![],
    };
    let mut port = FakeDiscoveryPort::new(vec![bare]);
    assert!(!establish(&mut port).encryption_key_present);

    // Discovery failure degrades to absent — never fabricated.
    let mut failing = FakeDiscoveryPort::new(vec![]);
    failing.fail = true;
    let report = establish(&mut failing);
    assert!(!report.encryption_key_present);
    assert!(report.token_keys.is_empty());
}
