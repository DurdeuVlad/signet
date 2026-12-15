//! Acceptance evidence for certificate export (slice 08.03, source case
//! K07): authorized export creates only the chosen public certificate in
//! a new path, byte-exact; collisions and unknown certificates reject
//! without artifacts; mismatched fixture bytes refuse publication.

#![cfg(windows)]

use signet::token::{ExportError, export_fixture_certificate};

fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest as _;
    format!("{:x}", sha2::Sha256::digest(data))
}

/// Smallest structurally valid self-signed-shaped DER-ish payload — the
/// export path treats bytes as opaque, so synthetic content suffices as
/// long as the fixture hash-binding is what is exercised.
fn synthetic_der(tag: u8) -> Vec<u8> {
    let mut bytes = vec![0x30, 0x82, 0x01, 0x00];
    bytes.extend(std::iter::repeat_n(tag, 100));
    bytes
}

fn directory(tag: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "signet-export-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&path).unwrap();
    path
}

fn write_fixture(dir: &std::path::Path, der: &[u8]) -> std::path::PathBuf {
    let hex: String = der.iter().map(|b| format!("{b:02x}")).collect();
    let json = format!(
        r#"{{"schema_version":"1.0","tokens":[{{"label":"T","manufacturer":"M","model":"X","serial":"00","certificate_access":"public","certificates":[{{"type":"signing","der_hex":"{hex}","issuer":"CN=S","not_before":"2026-01-01T00:00:00Z","not_after":"2036-01-01T00:00:00Z","key_usage":[],"extended_usage":[],"key_id":"01"}}],"key_ids":["01"]}}]}}"#
    );
    let path = dir.join("fixture.json");
    std::fs::write(&path, json).unwrap();
    path
}

/// Happy path: export writes exactly the certificate bytes, hash-bound
/// to the reviewed fingerprint, at a new path — nothing else.
#[test]
fn export_writes_exact_public_bytes_new_path() {
    let dir = directory("happy");
    let der = synthetic_der(0x42);
    let fp = sha256_hex(&der);
    let fixture = write_fixture(&dir, &der);
    let output = dir.join("exported.der");
    let report = export_fixture_certificate(&fixture, &fp, &output).expect("exports");
    assert_eq!(std::fs::read(&output).unwrap(), der, "byte-exact export");
    assert!(!report.private_key_exported, "no private key path exists");
    assert_eq!(report.byte_len, der.len() as u64);
    // Exactly one artifact created.
    let count = std::fs::read_dir(&dir).unwrap().count();
    assert_eq!(count, 2, "fixture plus export — nothing else");
}

/// Collision: existing destination refuses with zero modification.
#[test]
fn collision_rejects_without_overwrite() {
    let dir = directory("collision");
    let der = synthetic_der(0x42);
    let fp = sha256_hex(&der);
    let fixture = write_fixture(&dir, &der);
    let output = dir.join("exported.der");
    std::fs::write(&output, b"pre-existing precious bytes").unwrap();
    let error = export_fixture_certificate(&fixture, &fp, &output).expect_err("must refuse");
    assert_eq!(error, ExportError::DestinationExists);
    assert_eq!(
        std::fs::read(&output).unwrap(),
        b"pre-existing precious bytes"
    );
}

/// Unknown fingerprint rejects before any write; malformed fingerprint
/// rejects as invalid criteria.
#[test]
fn unknown_and_malformed_fingerprints_reject() {
    let dir = directory("unknown");
    let der = synthetic_der(0x42);
    let fixture = write_fixture(&dir, &der);
    let output = dir.join("out.der");
    let missing = sha256_hex(b"nonexistent");
    assert_eq!(
        export_fixture_certificate(&fixture, &missing, &output).expect_err("must refuse"),
        ExportError::CertificateNotFound
    );
    assert_eq!(
        export_fixture_certificate(&fixture, "not-hex", &output).expect_err("invalid"),
        ExportError::InvalidCriteria
    );
    assert!(!output.exists(), "no artifact for rejected exports");
}

/// A fixture whose hex bytes do not hash to the reviewed fingerprint is
/// lying — the export must not write unreviewed bytes. The hash binding
/// is structural: lookup IS by hash of decoded bytes, so a mismatched
/// fixture simply has no matching certificate.
#[test]
fn fixture_bytes_are_hash_bound() {
    let dir = directory("binding");
    let real = synthetic_der(0x42);
    let fp_of_real = sha256_hex(&real);
    // Fixture carries DIFFERENT bytes but we ask for fp_of_real — the
    // lookup hashes decoded bytes, so the lying fixture yields nothing.
    let lying = synthetic_der(0x99);
    let fixture = write_fixture(&dir, &lying);
    let output = dir.join("out.der");
    assert_eq!(
        export_fixture_certificate(&fixture, &fp_of_real, &output).expect_err("must refuse"),
        ExportError::CertificateNotFound,
        "bytes are exported only when their hash equals the reviewed fingerprint"
    );
    assert!(!output.exists());
    // Structural: no private key material can flow — the module has no
    // key access at all.
    let source =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/token.rs")).unwrap();
    let export_fn = source
        .split("pub fn export_fixture_certificate")
        .nth(1)
        .unwrap();
    let body = export_fn.split("fn hex_decode").next().unwrap();
    assert!(
        !body.contains("PIN") && !body.contains("pin("),
        "no PIN in export"
    );
    assert_eq!(
        body.matches("private_key").count(),
        1,
        "only the attestation field mentions private keys"
    );
}
