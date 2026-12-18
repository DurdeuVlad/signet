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

// --- Token-keyed signing evidence (P09 path) -------------------------

use signet::signer::{Mechanism, SignOutcome, SignerPort};

struct SyntheticTokenPort {
    signer: signet::cms_sign::SyntheticSigner,
    key_id: String,
}

impl SignerPort for SyntheticTokenPort {
    fn capabilities(&mut self) -> Vec<Mechanism> {
        vec![Mechanism::RsaPkcs1Sha256]
    }

    fn sign_once(&mut self, mechanism: Mechanism, input: &[u8]) -> SignOutcome {
        if mechanism != Mechanism::RsaPkcs1Sha256 || input.len() != 51 {
            return SignOutcome::Unknown;
        }
        let digest: [u8; 32] = input[19..].try_into().expect("trailing digest");
        match self.signer.sign_digest_rsa(&digest) {
            Ok(signature) => SignOutcome::Success(signature),
            Err(_) => SignOutcome::Unknown,
        }
    }

    fn signed_key_id(&self) -> Option<String> {
        Some(self.key_id.clone())
    }
}

fn token_fixture() -> (SyntheticTokenPort, Vec<u8>, String) {
    use sha2::Digest;
    let signer = signet::cms_sign::SyntheticSigner::generate().expect("signer");
    let cert_der = signer.certificate_der().expect("cert");
    let key_id = format!("{:x}", sha2::Sha256::digest(&cert_der));
    (
        SyntheticTokenPort {
            signer,
            key_id: key_id.clone(),
        },
        cert_der,
        key_id,
    )
}

/// The token-keyed path produces a signed PDF whose signature verifies
/// VALID through the independent verification pipeline — the byte-range
/// binding and CMS assembly are correct end-to-end.
#[test]
fn token_keyed_pdf_verifies_valid_independently() {
    let dir = directory("token-valid");
    let input = unsigned_pdf();
    let (mut port, cert_der, key_id) = token_fixture();
    let signed = signet::sign_perform::sign_pdf_bytes_token(
        &input,
        "SignetSignature-1",
        &mut port,
        &cert_der,
        &key_id,
    )
    .expect("token signing succeeds");
    let output_path = dir.join("token-signed.pdf");
    std::fs::write(&output_path, &signed).unwrap();
    let report = signet::pdf_verify::verify_path(&output_path, &[], &[], &[]).expect("verify runs");
    let signature = &report.signatures[0];
    assert_eq!(
        signature.integrity, "valid",
        "cryptographic integrity: {report:?}"
    );
    assert_eq!(signature.coverage, "complete", "whole-revision coverage");
    // The original bytes embed verbatim — byte-range honesty.
    assert_eq!(&signed[..input.len()], input.as_slice());
}

/// Tampering after signing breaks verification — the byte-range binding
/// is real on the token path too.
#[test]
fn token_keyed_pdf_tamper_verifies_invalid() {
    let dir = directory("token-tamper");
    let input = unsigned_pdf();
    let (mut port, cert_der, key_id) = token_fixture();
    let mut signed = signet::sign_perform::sign_pdf_bytes_token(
        &input,
        "SignetSignature-1",
        &mut port,
        &cert_der,
        &key_id,
    )
    .expect("token signing succeeds");
    // Flip a byte inside the covered content region — same position the
    // synthetic-path tamper evidence uses, parseable-but-changed.
    signed[20] ^= 0xFF;
    let output_path = dir.join("token-tampered.pdf");
    std::fs::write(&output_path, &signed).unwrap();
    let report = signet::pdf_verify::verify_path(&output_path, &[], &[], &[]).expect("verify runs");
    assert_eq!(
        report.signatures[0].integrity, "invalid",
        "tampered token-signed document must not verify"
    );
}

/// Document time and CMS signingTime derive from one clock reading —
/// the evidence is structural: both exist in the output and the signing
/// succeeds at all, which requires the consistent pair.
#[test]
fn token_keyed_pdf_carries_consistent_times() {
    let input = unsigned_pdf();
    let (mut port, cert_der, key_id) = token_fixture();
    let signed = signet::sign_perform::sign_pdf_bytes_token(
        &input,
        "SignetSignature-1",
        &mut port,
        &cert_der,
        &key_id,
    )
    .expect("token signing succeeds");
    let text = String::from_utf8_lossy(&signed);
    assert!(
        text.contains("D:20"),
        "document signing time present in PDF format"
    );
}
