//! Acceptance evidence for invisible disposable-PDF signing (02.03):
//! an authorized synthetic operation creates a signed output without
//! overwriting, independent verification confirms whole-revision
//! integrity, and interruption after invocation reports unknown without
//! retry (P01/P07).

#![cfg(windows)]

use std::io::Write;
use std::path::PathBuf;

use signet::sign_perform::{PerformOutcome, perform_invisible_signing};

fn build_pdf(objects: &[Vec<u8>]) -> Vec<u8> {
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

fn directory(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("signet-perform-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&path).unwrap();
    path
}

/// P01 core: a synthetic signing operation creates a new signed output
/// and the source document is never modified.
#[test]
fn synthetic_operation_creates_signed_output_without_overwriting() {
    let dir = directory("basic");
    let input = unsigned_pdf();
    let input_path = dir.join("input.pdf");
    std::fs::write(&input_path, &input).unwrap();
    let input_before = std::fs::read(&input_path).unwrap();

    let output_path = dir.join("signed.pdf");
    let outcome = perform_invisible_signing(&input, "SignetSignature-1", &output_path);
    assert_eq!(outcome, PerformOutcome::Signed, "{outcome:?}");

    // Source untouched — byte for byte.
    assert_eq!(std::fs::read(&input_path).unwrap(), input_before);
    // Output exists and embeds the original bytes verbatim.
    let signed = std::fs::read(&output_path).unwrap();
    assert!(signed.len() > input.len());
    assert_eq!(&signed[..input.len()], input.as_slice());
}

/// Independent verification through the real M01 pipeline confirms
/// cryptographic validity and whole-revision coverage.
#[test]
fn independent_verification_confirms_whole_revision_integrity() {
    let dir = directory("verify");
    let input = unsigned_pdf();
    let output_path = dir.join("signed.pdf");
    let outcome = perform_invisible_signing(&input, "SignetSignature-1", &output_path);
    assert_eq!(outcome, PerformOutcome::Signed);

    let report = signet::pdf_verify::verify_path(&output_path, &[], &[], &[]).expect("verify runs");
    assert_eq!(report.signatures.len(), 1, "exactly one signature");
    let signature = &report.signatures[0];
    assert_eq!(signature.integrity, "valid", "cryptographic integrity");
    assert_eq!(signature.coverage, "complete", "whole-revision coverage");
}

/// Any modification of the signed content after the fact breaks the
/// cryptographic verification — tamper evidence end to end.
#[test]
fn tampering_with_signed_bytes_breaks_verification() {
    let dir = directory("tamper");
    let input = unsigned_pdf();
    let output_path = dir.join("signed.pdf");
    assert_eq!(
        perform_invisible_signing(&input, "SignetSignature-1", &output_path),
        PerformOutcome::Signed
    );
    // Flip a byte inside the covered region (the original content).
    let mut tampered = std::fs::read(&output_path).unwrap();
    tampered[20] ^= 0xFF;
    std::fs::write(&output_path, &tampered).unwrap();
    let report = signet::pdf_verify::verify_path(&output_path, &[], &[], &[]).unwrap();
    assert_eq!(
        report.signatures[0].integrity, "invalid",
        "tampered content must not verify"
    );
}

/// P07: when the publish step cannot complete, the outcome is the
/// honest unknown terminal state — never a retry, never a fabricated
/// success, and no partial output exists.
#[test]
fn interrupted_publish_reports_unknown_without_retry() {
    let dir = directory("interrupted");
    let input = unsigned_pdf();
    // A publish target inside a nonexistent directory cannot complete.
    let output_path = dir.join("nonexistent-dir").join("signed.pdf");
    let outcome = perform_invisible_signing(&input, "SignetSignature-1", &output_path);
    assert_eq!(outcome, PerformOutcome::Unknown, "{outcome:?}");
    assert!(
        !output_path.exists(),
        "no partial or fabricated output may exist"
    );
}

/// A second signing operation over the same input produces a second
/// signature revision — multi-signature chaining works through the same
/// machinery.
#[test]
fn second_signature_chains_incrementally() {
    let dir = directory("chain");
    let input = unsigned_pdf();
    let first_path = dir.join("signed-once.pdf");
    assert_eq!(
        perform_invisible_signing(&input, "SignetSignature-1", &first_path),
        PerformOutcome::Signed
    );
    let first_bytes = std::fs::read(&first_path).unwrap();
    let second_path = dir.join("signed-twice.pdf");
    let outcome = perform_invisible_signing(&first_bytes, "SignetSignature-2", &second_path);
    assert_eq!(outcome, PerformOutcome::Signed, "{outcome:?}");

    let report = signet::pdf_verify::verify_path(&second_path, &[], &[], &[]).unwrap();
    assert_eq!(report.signatures.len(), 2, "both signatures discovered");
    assert!(
        report.signatures.iter().all(|sig| sig.integrity == "valid"),
        "both signatures must verify: {:?}",
        report
            .signatures
            .iter()
            .map(|s| s.integrity)
            .collect::<Vec<_>>()
    );
    // The latest signature covers the whole revision.
    assert!(
        report
            .signatures
            .iter()
            .any(|sig| sig.coverage == "complete"),
        "at least the final signature covers the whole revision"
    );
}

/// Unsupported inputs fail honestly — never a fabricated output.
#[test]
fn unsupported_input_produces_no_output() {
    let dir = directory("unsupported");
    let output_path = dir.join("signed.pdf");
    let outcome = perform_invisible_signing(b"not a pdf at all", "SignetSignature-1", &output_path);
    assert_eq!(outcome, PerformOutcome::UnsupportedInput);
    assert!(!output_path.exists());
}

/// P01 full chain: the operation is *authorized* — the plan digest binds the
/// authorization, validation runs completely before any signing access, and
/// the bytes signed are structurally the same buffer validation digest-checked
/// (validate_and_load returns the single read; no re-read by path exists).
#[test]
fn authorized_operation_signs_exactly_the_validated_bytes() {
    use serde_json::json;
    use sha2::Digest as _;

    let dir = directory("authorized");
    let input = unsigned_pdf();
    let input_path = dir.join("input.pdf");
    std::fs::write(&input_path, &input).unwrap();
    let output_path = dir.join("signed.pdf");

    // Synthetic token fixture whose certificate fingerprint the plan binds.
    let der_hex = "3082010203040500";
    let der: Vec<u8> = (0..der_hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&der_hex[index..index + 2], 16).unwrap())
        .collect();
    let fingerprint = format!("{:x}", sha2::Sha256::digest(&der));
    let cert = json!({
        "type": "x509-signing", "der_hex": der_hex, "issuer": "Synthetic CA",
        "not_before": "2026-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z",
        "key_usage": ["digital-signature"], "extended_usage": [], "key_id": "key-1",
    });
    let token = json!({
        "label": "TokenA", "manufacturer": "M", "model": "M", "serial": "sn-1",
        "certificate_access": "public", "certificates": [cert], "key_ids": ["key-1"],
    });
    let fixture = dir.join("tokens.json");
    std::fs::write(
        &fixture,
        json!({"schema_version": "1.0", "tokens": [token]}).to_string(),
    )
    .unwrap();

    // The plan is generated through the real preview command — the same plan
    // shape a user authorizes — then bound by its canonical digest.
    let preview = std::process::Command::new(env!("CARGO_BIN_EXE_signet"))
        .args([
            "pdf-sign",
            "preview",
            "--json",
            input_path.to_str().unwrap(),
            "--output",
            output_path.to_str().unwrap(),
            "--certificate",
            &fingerprint,
        ])
        .output()
        .unwrap();
    let envelope: serde_json::Value = serde_json::from_slice(&preview.stdout).unwrap();
    assert_eq!(envelope["status"], "success", "preview failed: {envelope}");
    let plan_text = envelope["data"]["plan_canonical_json"]
        .as_str()
        .unwrap()
        .to_string();
    let authorization = envelope["data"]["plan_sha256"]
        .as_str()
        .unwrap()
        .to_string();

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;
    let (report, bytes) = signet::sign_execute::validate_and_load(
        &plan_text,
        Some(&authorization),
        Some(&fixture),
        now,
    )
    .expect("authorized validation must pass");
    assert_eq!(report.validation, "passed");
    // Structural same-buffer discipline: the digest of the returned bytes is
    // exactly the input binding the plan authorizes.
    assert_eq!(
        format!("{:x}", sha2::Sha256::digest(&bytes)),
        report.input_sha256
    );

    let outcome = perform_invisible_signing(&bytes, "SignetSignature-1", &output_path);
    assert_eq!(outcome, PerformOutcome::Signed, "{outcome:?}");
    assert!(
        output_path.exists(),
        "authorized operation must create the output"
    );
    let signed = std::fs::read(&output_path).unwrap();
    assert_eq!(&signed[..input.len()], &input[..], "source bytes unaltered");
    let report = signet::pdf_verify::verify_path(&output_path, &[], &[], &[]).expect("verify runs");
    assert_eq!(report.signatures[0].coverage, "complete");
    assert_eq!(report.signatures[0].integrity, "valid");
}
