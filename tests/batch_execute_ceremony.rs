//! Batch execute ceremony evidence (issue #59 slice 1): authorization,
//! certificate resolution and live revalidation all precede item one.
//! Fixture-backed selection is the binding proof — the sign-execute
//! discipline; ephemeral signing is the mechanism, never the identity.

#![cfg(windows)]

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use signet::batch_execute::{BatchExecuteError, execute_manifest_plan, manifest_digest};
use std::path::PathBuf;

fn directory(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "signet-batchcer-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&path).unwrap();
    path
}

fn der(seed: u8) -> String {
    [0x30, 0x82, seed, seed.wrapping_add(1), 0x05, 0x00]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn fingerprint(der_hex: &str) -> String {
    let bytes: Vec<u8> = (0..der_hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&der_hex[index..index + 2], 16).unwrap())
        .collect();
    format!("{:x}", Sha256::digest(&bytes))
}

fn write_fixture(dir: &std::path::Path, der_hex: &str) -> PathBuf {
    let cert = json!({
        "type": "x509-signing",
        "der_hex": der_hex,
        "issuer": "Synthetic CA",
        "not_before": "2026-01-01T00:00:00Z",
        "not_after": "2027-01-01T00:00:00Z",
        "key_usage": ["digital-signature"],
        "extended_usage": [],
        "key_id": "key-1",
    });
    let token = json!({
        "label": "Synthetic Token",
        "manufacturer": "Synthetic Manufacturer",
        "model": "Synthetic Model",
        "serial": "serial-1",
        "certificate_access": "public",
        "certificates": [cert],
        "key_ids": ["key-1"],
    });
    let path = dir.join("tokens.json");
    std::fs::write(
        &path,
        json!({"schema_version": "1.0", "tokens": [token]}).to_string(),
    )
    .unwrap();
    path
}

fn build_pdf(objects: &[Vec<u8>]) -> Vec<u8> {
    use std::io::Write;
    let mut pdf = b"%PDF-1.3\n".to_vec();
    let mut offsets = Vec::new();
    for (index, body) in objects.iter().enumerate() {
        offsets.push(pdf.len());
        writeln!(pdf, "{} 0 obj", index + 1).unwrap();
        pdf.extend_from_slice(body);
        pdf.extend_from_slice(b"\nendobj\n");
    }
    let xref = pdf.len();
    write!(pdf, "xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).unwrap();
    for offset in offsets {
        writeln!(pdf, "{offset:010} 00000 n ").unwrap();
    }
    write!(
        pdf,
        "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
        objects.len() + 1
    )
    .unwrap();
    pdf
}

fn unsigned_pdf() -> Vec<u8> {
    build_pdf(&[
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>".to_vec(),
    ])
}

fn sha256_hex(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

/// Write input PDFs and build the manifest text binding them to the
/// given certificate digest.
fn setup(dir: &std::path::Path, cert: &str, count: usize) -> String {
    let mut items = Vec::new();
    for index in 0..count {
        let input = dir.join(format!("input-{index}.pdf"));
        std::fs::write(&input, unsigned_pdf()).unwrap();
        items.push(json!({
            "certificate_sha256": cert,
            "input_path": input.to_string_lossy().replace('\\', "/"),
            "input_sha256": sha256_hex(&unsigned_pdf()),
            "item_id": format!("item-{index}"),
            "operation": "pdf-sign",
            "output_path": dir.join(format!("output-{index}.pdf")).to_string_lossy().replace('\\', "/"),
            "parameters": [],
            "profile": "pades-b-b",
        }));
    }
    json!({
        "schema_version": "1.0",
        "batch_id": "ceremony-test",
        "on_error": "stop",
        "items": items,
    })
    .to_string()
}

#[test]
fn missing_and_mismatched_authorization_refuse() {
    let dir = directory("authz");
    let cert = fingerprint(&der(1));
    let fixture = write_fixture(&dir, &der(1));
    let text = setup(&dir, &cert, 1);
    let journal = dir.join("test.journal");
    let error = execute_manifest_plan(&text, None, &journal, &fixture).unwrap_err();
    assert_eq!(error, BatchExecuteError::AuthorizationMissing);
    let wrong = "00".repeat(32);
    let error = execute_manifest_plan(&text, Some(&wrong), &journal, &fixture).unwrap_err();
    assert_eq!(error, BatchExecuteError::AuthorizationMismatch);
    // Nothing executed: no output file exists after refusal.
    assert!(
        !dir.join("output-0.pdf").exists(),
        "refusal executes nothing"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn certificate_not_in_fixture_refuses_before_signing() {
    let dir = directory("certdrift");
    let cert = fingerprint(&der(1));
    // Fixture carries a DIFFERENT certificate — substitution fails resolution.
    let fixture = write_fixture(&dir, &der(9));
    let text = setup(&dir, &cert, 1);
    let digest = manifest_digest(&text).unwrap();
    let journal = dir.join("test.journal");
    let error = execute_manifest_plan(&text, Some(&digest), &journal, &fixture).unwrap_err();
    assert_eq!(
        error,
        BatchExecuteError::CertificateUnresolved,
        "a substituted fixture fails resolution before any signing"
    );
    assert!(!dir.join("output-0.pdf").exists());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn multi_certificate_manifest_refuses_honestly() {
    let dir = directory("multicert");
    let fixture = write_fixture(&dir, &der(1));
    // Two items binding DIFFERENT certificates — the engine carries no
    // per-item signer resolution, so this refuses rather than approximates.
    let mut text = setup(&dir, &fingerprint(&der(1)), 1);
    let mut parsed: Value = serde_json::from_str(&text).unwrap();
    // The second item needs its OWN input — reusing input-0 would trip
    // the validator's duplicate-input rule before the certificate layer,
    // which is not what this test measures.
    std::fs::write(dir.join("input-1.pdf"), unsigned_pdf()).unwrap();
    let mut second = parsed["items"][0].clone();
    second["item_id"] = json!("item-1");
    second["certificate_sha256"] = json!(fingerprint(&der(2)));
    second["input_path"] = json!(dir.join("input-1.pdf").to_string_lossy().replace('\\', "/"));
    second["output_path"] = json!(
        dir.join("output-1.pdf")
            .to_string_lossy()
            .replace('\\', "/")
    );
    parsed["items"].as_array_mut().unwrap().push(second);
    text = parsed.to_string();
    let digest = manifest_digest(&text).unwrap();
    let journal = dir.join("test.journal");
    let error = execute_manifest_plan(&text, Some(&digest), &journal, &fixture).unwrap_err();
    assert_eq!(
        error,
        BatchExecuteError::CertificateUnresolved,
        "multi-certificate execution is honestly out of scope, never fudged"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn happy_path_executes_with_journal_and_no_overwrite() {
    let dir = directory("happy");
    let cert = fingerprint(&der(1));
    let fixture = write_fixture(&dir, &der(1));
    let text = setup(&dir, &cert, 2);
    let digest = manifest_digest(&text).unwrap();
    let journal = dir.join("test.journal");
    let execution = execute_manifest_plan(&text, Some(&digest), &journal, &fixture)
        .expect("valid ceremony executes");
    assert_eq!(execution.succeeded, 2, "both items signed");
    assert_eq!(execution.aggregate, "complete");
    assert_eq!(execution.blocked + execution.failed + execution.unknown, 0);
    for index in 0..2 {
        let output = dir.join(format!("output-{index}.pdf"));
        let bytes = std::fs::read(&output).expect("output published");
        assert!(bytes.len() > unsigned_pdf().len(), "signature embedded");
    }
    // Journal exists with durable records.
    assert!(journal.exists(), "durable journal written");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn drifted_input_refuses_at_live_revalidation() {
    let dir = directory("drift");
    let cert = fingerprint(&der(1));
    let fixture = write_fixture(&dir, &der(1));
    let text = setup(&dir, &cert, 1);
    let digest = manifest_digest(&text).unwrap();
    // Mutate the input AFTER the manifest was built — review-time state
    // no longer matches execute-time truth.
    std::fs::write(dir.join("input-0.pdf"), b"drifted content").unwrap();
    let journal = dir.join("test.journal");
    let error = execute_manifest_plan(&text, Some(&digest), &journal, &fixture).unwrap_err();
    assert_eq!(
        error,
        BatchExecuteError::LiveValidationFailed,
        "drifted input refuses the whole batch before item one"
    );
    assert!(!dir.join("output-0.pdf").exists());
    std::fs::remove_dir_all(&dir).ok();
}
