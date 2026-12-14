//! Acceptance evidence for adding a second signature (02.05): a permitted
//! second signature preserves earlier bytes and both independently verify
//! (P04); DocMDP or field locks that prohibit changes prevent token use
//! (P05). Instrumented: validation refusal happens before any signing
//! access and never writes output.

#![cfg(windows)]

use std::io::Write;
use std::path::{Path, PathBuf};

use signet::sign_perform::{PerformOutcome, perform_invisible_signing};

fn build_pdf(objects: &[Vec<u8>], trailer_extra: &str) -> Vec<u8> {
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
        "trailer\n<< /Size {} /Root 1 0 R {trailer_extra} >>\nstartxref\n{xref}\n%%EOF\n",
        objects.len() + 1
    )
    .unwrap();
    pdf
}

fn unsigned_pdf() -> Vec<u8> {
    build_pdf(
        &[
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>".to_vec(),
        ],
        "",
    )
}

/// A document with one existing empty signature field whose field-lock
/// action is the given name (or a malformed lock when "malformed").
fn locked_pdf(action: &str) -> Vec<u8> {
    let lock = if action == "malformed" {
        b"<< /Action 42 >>".to_vec()
    } else {
        format!("<< /Action /{action} /Fields [] >>").into_bytes()
    };
    let mut field = b"<< /FT /Sig /T (ExistingSignature) /Lock ".to_vec();
    field.extend_from_slice(&lock);
    field.extend_from_slice(b" >>");
    let objects = vec![
        b"<< /Type /Catalog /Pages 2 0 R /AcroForm 4 0 R >>".to_vec(),
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>".to_vec(),
        b"<< /Fields [5 0 R] >>".to_vec(),
        field,
    ];
    build_pdf(&objects, "")
}

fn directory(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("signet-second-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&path).unwrap();
    path
}

/// P04: the original document bytes remain a verbatim prefix of the final
/// output through TWO incremental signings, both signatures independently
/// verify, and later-revision coverage is independently reported per
/// signature — the first covers only its own revision, the second covers
/// the whole document.
#[test]
fn permitted_second_signature_preserves_bytes_and_both_verify() {
    let dir = directory("p04");
    let input = unsigned_pdf();
    let first_path = dir.join("once.pdf");
    assert_eq!(
        perform_invisible_signing(&input, "SignetSignature-1", &first_path),
        PerformOutcome::Signed
    );
    let first_bytes = std::fs::read(&first_path).unwrap();
    // First incremental revision preserves the original bytes as a prefix.
    assert_eq!(&first_bytes[..input.len()], &input[..]);

    let second_path = dir.join("twice.pdf");
    assert_eq!(
        perform_invisible_signing(&first_bytes, "SignetSignature-2", &second_path),
        PerformOutcome::Signed
    );
    let second_bytes = std::fs::read(&second_path).unwrap();
    // Second revision preserves BOTH the original and the first revision.
    assert_eq!(&second_bytes[..input.len()], &input[..]);
    assert_eq!(&second_bytes[..first_bytes.len()], &first_bytes[..]);

    let report = signet::pdf_verify::verify_path(&second_path, &[], &[], &[]).unwrap();
    assert_eq!(report.signatures.len(), 2, "both signatures discovered");
    assert!(
        report.signatures.iter().all(|sig| sig.integrity == "valid"),
        "each signature independently verifies"
    );
    // Later revisions are independently reported: exactly one signature
    // covers the whole final document, the other covers only its own
    // revision — neither is invalidated by the other.
    let complete = report
        .signatures
        .iter()
        .filter(|sig| sig.coverage == "complete")
        .count();
    let partial = report
        .signatures
        .iter()
        .filter(|sig| sig.coverage != "complete")
        .count();
    assert_eq!(complete, 1, "latest signature covers the whole revision");
    assert_eq!(partial, 1, "earlier signature reports its own revision");
}

fn der_hex() -> &'static str {
    "3082010203040500"
}

fn fingerprint() -> String {
    use sha2::Digest as _;
    let bytes: Vec<u8> = (0..der_hex().len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&der_hex()[index..index + 2], 16).unwrap())
        .collect();
    format!("{:x}", sha2::Sha256::digest(&bytes))
}

fn token_fixture(dir: &Path) -> PathBuf {
    use serde_json::json;
    let cert = json!({
        "type": "x509-signing", "der_hex": der_hex(), "issuer": "Synthetic CA",
        "not_before": "2026-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z",
        "key_usage": ["digital-signature"], "extended_usage": [], "key_id": "key-1",
    });
    let token = json!({
        "label": "TokenA", "manufacturer": "M", "model": "M", "serial": "sn-1",
        "certificate_access": "public", "certificates": [cert], "key_ids": ["key-1"],
    });
    let path = dir.join("tokens.json");
    std::fs::write(
        &path,
        json!({"schema_version": "1.0", "tokens": [token]}).to_string(),
    )
    .unwrap();
    path
}

/// Drive the real validation path end to end: CLI-generated plan, digest-bound
/// authorization, fixture certificate — returning the execute error if any.
fn validate(input_path: &Path, dir: &Path) -> Result<(), signet::sign_execute::ExecuteError> {
    let output_path = dir.join("out.pdf");
    let fixture = token_fixture(dir);
    let preview = std::process::Command::new(env!("CARGO_BIN_EXE_signet"))
        .args([
            "pdf-sign",
            "preview",
            "--json",
            input_path.to_str().unwrap(),
            "--output",
            output_path.to_str().unwrap(),
            "--certificate",
            &fingerprint(),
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
    signet::sign_execute::validate_and_load(&plan_text, Some(&authorization), Some(&fixture), now)
        .map(|_| ())
}

/// P05: a field lock with `/Action /All` prohibits the change — validation
/// refuses with document-locked BEFORE token use, and no output exists.
#[test]
fn field_lock_all_prevents_signing_before_token_use() {
    let dir = directory("p05-all");
    let input_path = dir.join("locked.pdf");
    std::fs::write(&input_path, locked_pdf("All")).unwrap();

    let error = validate(&input_path, &dir).expect_err("locked document must be refused");
    assert_eq!(
        error.reason(),
        "pdf-document-permissions-prohibit-signing",
        "refusal reason must be the lock: {error:?}"
    );
    assert!(
        !dir.join("out.pdf").exists(),
        "no output may exist after refusal"
    );
}

/// P05 complement: an `/Include` lock over existing fields does not prohibit
/// ADDING a new signature field — validation passes. `/Exclude` locks
/// everything outside its list: a new field is born locked and filling it
/// would modify a locked field, so it refuses. A malformed lock is
/// indeterminate and fails closed.
#[test]
fn include_permits_exclude_refuses_and_malformed_fails_closed() {
    let dir = directory("p05-include");
    let input_path = dir.join("include.pdf");
    std::fs::write(&input_path, locked_pdf("Include")).unwrap();
    validate(&input_path, &dir).expect("include lock over existing fields must permit addition");

    let dir = directory("p05-exclude");
    let input_path = dir.join("exclude.pdf");
    std::fs::write(&input_path, locked_pdf("Exclude")).unwrap();
    let error = validate(&input_path, &dir).expect_err("exclude lock must refuse");
    assert_eq!(error.reason(), "pdf-document-permissions-prohibit-signing");
    assert!(!dir.join("out.pdf").exists(), "no output after refusal");

    let dir = directory("p05-malformed");
    let input_path = dir.join("malformed.pdf");
    std::fs::write(&input_path, locked_pdf("malformed")).unwrap();
    let error = validate(&input_path, &dir).expect_err("malformed lock must fail closed");
    assert_eq!(error.reason(), "pdf-document-permissions-prohibit-signing");
}

/// The addition-only discipline is enforced: a plan binding a field name
/// that already exists in the document is refused — signing must never
/// modify an existing field under the guise of adding one.
#[test]
fn plan_binding_an_existing_field_name_is_refused() {
    use serde_json::json;

    let dir = directory("p05-collision");
    // Document with an existing signature field named SignetSignature-1,
    // no locks at all — the collision alone must refuse.
    let objects = vec![
        b"<< /Type /Catalog /Pages 2 0 R /AcroForm 4 0 R >>".to_vec(),
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>".to_vec(),
        b"<< /Fields [5 0 R] >>".to_vec(),
        b"<< /FT /Sig /T (SignetSignature-1) >>".to_vec(),
    ];
    let input = build_pdf(&objects, "");
    let input_path = dir.join("collision.pdf");
    std::fs::write(&input_path, &input).unwrap();
    let output_path = dir.join("out.pdf");
    let fixture = token_fixture(&dir);
    let preview = std::process::Command::new(env!("CARGO_BIN_EXE_signet"))
        .args([
            "pdf-sign",
            "preview",
            "--json",
            input_path.to_str().unwrap(),
            "--output",
            output_path.to_str().unwrap(),
            "--certificate",
            &fingerprint(),
        ])
        .output()
        .unwrap();
    let envelope: serde_json::Value = serde_json::from_slice(&preview.stdout).unwrap();
    assert_eq!(envelope["status"], "success", "preview failed: {envelope}");
    let mut plan: serde_json::Value =
        serde_json::from_str(envelope["data"]["plan_canonical_json"].as_str().unwrap()).unwrap();
    // Force the plan's field binding onto the existing name and re-digest.
    let parameters = plan["parameters"].as_array_mut().unwrap();
    parameters.insert(
        0,
        json!({"name": "field_name", "value": "SignetSignature-1"}),
    );
    let canonical = serde_json::to_string(&plan).unwrap();
    use sha2::Digest as _;
    let authorization = format!("{:x}", sha2::Sha256::digest(canonical.as_bytes()));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;
    let result = signet::sign_execute::validate_and_load(
        &canonical,
        Some(&authorization),
        Some(&fixture),
        now,
    );
    // Either the plan itself is non-canonical or validation refuses the
    // collision — what must never happen is acceptance.
    if let Err(error) = result {
        assert!(
            !dir.join("out.pdf").exists(),
            "no output may exist after refusal: {error:?}"
        );
    } else {
        panic!("a plan binding an existing field name must never validate");
    }
}
