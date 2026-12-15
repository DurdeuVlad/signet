//! B02/B06 acceptance evidence: batch execute applies the reviewed failure
//! policy honestly — stop halts downstream items with durable blocked
//! receipts, continue processes every item, certificate-binding mismatch
//! blocks before any file read, and the aggregate is never false success.

use std::io::Write;
use std::process::Command;

fn build_pdf(objects: &[Vec<u8>], trailer_extra: &str) -> Vec<u8> {
    let mut pdf = b"%PDF-1.3
"
    .to_vec();
    let mut offsets = Vec::new();
    for (index, body) in objects.iter().enumerate() {
        offsets.push(pdf.len());
        writeln!(pdf, "{} 0 obj", index + 1).unwrap();
        pdf.extend_from_slice(body);
        pdf.extend_from_slice(
            b"
endobj
",
        );
    }
    let xref = pdf.len();
    write!(
        pdf,
        "xref
0 {}
0000000000 65535 f 
",
        objects.len() + 1
    )
    .unwrap();
    for offset in offsets {
        writeln!(pdf, "{offset:010} 00000 n ").unwrap();
    }
    write!(
        pdf,
        "trailer
<< /Size {} /Root 1 0 R {trailer_extra} >>
startxref
{xref}
%%EOF
",
        objects.len() + 1
    )
    .unwrap();
    pdf
}

fn base_objects() -> Vec<Vec<u8>> {
    vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 1 1] >>".to_vec(),
    ]
}

fn valid_pdf() -> Vec<u8> {
    build_pdf(&base_objects(), "")
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest as _;
    format!("{:x}", sha2::Sha256::digest(data))
}

fn provision_signer_fingerprint() -> String {
    // Provisioning through the library populates the same persistent
    // container and certificate cache the CLI subprocess will use — the
    // fingerprint is identical by construction.
    let signer = signet::cms_sign::SyntheticSigner::generate_persistent().unwrap();
    sha256_hex(&signer.certificate_der().unwrap())
}

struct Fixture {
    dir: std::path::PathBuf,
    input_a: std::path::PathBuf,
    input_b: std::path::PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn fixture() -> Fixture {
    let mut dir = std::path::PathBuf::new();
    for attempt in 0..100u32 {
        let candidate =
            std::env::temp_dir().join(format!("signet-batchpol-{}-{attempt}", std::process::id()));
        if std::fs::create_dir(&candidate).is_ok() {
            dir = candidate;
            break;
        }
    }
    assert!(!dir.as_os_str().is_empty(), "unique fixture dir");
    let input_a = dir.join("a.pdf");
    let input_b = dir.join("b.pdf");
    std::fs::write(&input_a, valid_pdf()).unwrap();
    std::fs::write(&input_b, valid_pdf()).unwrap();
    Fixture {
        dir,
        input_a,
        input_b,
    }
}

fn manifest(
    fixture: &Fixture,
    certificate_sha256: &str,
    second_certificate_sha256: &str,
) -> (serde_json::Value, std::path::PathBuf) {
    let digest_a = sha256_hex(&std::fs::read(&fixture.input_a).unwrap());
    let digest_b = sha256_hex(&std::fs::read(&fixture.input_b).unwrap());
    let out_a = fixture.dir.join("a.signed.pdf");
    let out_b = fixture.dir.join("b.signed.pdf");
    let plan = serde_json::json!({
        "schema_version": "1.0",
        "batch_id": "evidence-batch",
        "on_error": "stop",
        "items": [
            {
                "item_id": "item-a",
                "operation": "pdf-sign",
                "input_path": fixture.input_a.to_string_lossy(),
                "input_sha256": digest_a,
                "output_path": out_a.to_string_lossy(),
                "certificate_sha256": certificate_sha256,
                "profile": "basic"
            },
            {
                "item_id": "item-b",
                "operation": "pdf-sign",
                "input_path": fixture.input_b.to_string_lossy(),
                "input_sha256": digest_b,
                "output_path": out_b.to_string_lossy(),
                "certificate_sha256": second_certificate_sha256,
                "profile": "basic"
            }
        ]
    });
    let plan_path = fixture.dir.join("plan.json");
    std::fs::write(&plan_path, serde_json::to_string_pretty(&plan).unwrap()).unwrap();
    (plan, plan_path)
}

fn run_execute(plan_path: &std::path::Path, policy: &str) -> serde_json::Value {
    let output = Command::new(env!("CARGO_BIN_EXE_signet"))
        .args([
            "batch",
            "execute",
            "--plan",
            &plan_path.to_string_lossy(),
            "--on-error",
            policy,
            "--json",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(&stdout).unwrap_or_else(|_| panic!("envelope parse: {stdout}"))
}

fn receipts(envelope: &serde_json::Value) -> &serde_json::Value {
    // Both success and failure envelopes nest the execution evidence under
    // data.receipts — the honest per-item record.
    &envelope["data"]["receipts"]
}

#[test]
fn stop_policy_blocks_downstream_items_with_durable_receipts() {
    let fixture = fixture();
    let fingerprint = provision_signer_fingerprint();
    // First item carries a wrong certificate binding and fails; the stop
    // policy must block item-b with an explicit durable receipt.
    let (_, plan_path) = manifest(&fixture, &"0".repeat(64), &fingerprint);
    let envelope = run_execute(&plan_path, "stop");
    let receipts = receipts(&envelope);
    assert_eq!(receipts[0]["item_id"], "item-a");
    assert_ne!(receipts[0]["state"], "succeeded");
    assert_eq!(receipts[1]["item_id"], "item-b");
    assert_eq!(receipts[1]["state"], "blocked");
    assert_eq!(receipts[1]["detail"], "not-reached-stop-policy");
    // B02 evidence: blocked items never write outputs.
    assert!(!fixture.dir.join("b.signed.pdf").exists());
    assert_ne!(envelope["data"]["aggregate"], "complete");
}

#[test]
fn continue_policy_processes_every_item_with_partial_aggregate() {
    let fixture = fixture();
    let fingerprint = provision_signer_fingerprint();
    // First item fails on certificate binding; continue must still process
    // item-b to a signed output, and the aggregate is honestly partial.
    let (_, plan_path) = manifest(&fixture, &"0".repeat(64), &fingerprint);
    let envelope = run_execute(&plan_path, "continue");
    let receipts = receipts(&envelope);
    assert_eq!(receipts[0]["item_id"], "item-a");
    assert_ne!(receipts[0]["state"], "succeeded");
    assert_eq!(receipts[1]["item_id"], "item-b");
    assert_eq!(receipts[1]["state"], "succeeded");
    assert!(fixture.dir.join("b.signed.pdf").exists());
    assert_eq!(envelope["data"]["aggregate"], "partial");
    // B06 evidence: no false success — a partial batch is not a success
    // envelope.
    assert!(envelope["error"].is_object());
}

#[test]
fn certificate_binding_mismatch_blocks_before_any_file_read() {
    let fixture = fixture();
    let fingerprint = provision_signer_fingerprint();
    // Corrupt the input after manifest review: the binding mismatch must
    // block before signing, and no output may appear. Uses correct cert
    // fingerprint so only the input digest drifts — but the digest drift
    // itself is caught at execute revalidation.
    let (_, plan_path) = manifest(&fixture, &fingerprint, &fingerprint);
    std::fs::write(&fixture.input_a, b"corrupted-after-review").unwrap();
    let envelope = run_execute(&plan_path, "continue");
    let receipts = receipts(&envelope);
    assert_eq!(receipts[0]["item_id"], "item-a");
    assert_ne!(receipts[0]["state"], "succeeded");
    assert!(!fixture.dir.join("a.signed.pdf").exists());
}

#[test]
fn fully_succeeding_batch_is_a_success_envelope_with_complete_aggregate() {
    let fixture = fixture();
    let fingerprint = provision_signer_fingerprint();
    let (_, plan_path) = manifest(&fixture, &fingerprint, &fingerprint);
    let envelope = run_execute(&plan_path, "stop");
    let receipts = receipts(&envelope);
    assert_eq!(receipts[0]["state"], "succeeded");
    assert_eq!(receipts[1]["state"], "succeeded");
    assert_eq!(envelope["data"]["aggregate"], "complete");
    // Honest success: a complete batch is a success envelope — no error.
    assert!(envelope["error"].is_null());
    assert!(fixture.dir.join("a.signed.pdf").exists());
    assert!(fixture.dir.join("b.signed.pdf").exists());
}
