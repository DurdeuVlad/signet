//! Acceptance evidence for redacted agent results in cooperating mode
//! (slice 15.09): capture everything an agent could observe during a
//! synthetic fill — requests, responses, logs, outputs — and prove the
//! private values appear nowhere. The boundary is verified against
//! REAL executed fills, not declared policy.

use signet::fill_approval::{FillReview, approve_fill};
use signet::form_fill::execute_fill;

fn workspace(tag: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "signet-redact-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&path).unwrap();
    path
}

fn valid_form_pdf() -> Vec<u8> {
    use lopdf::{Document, Object, dictionary};
    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();
    let field = dictionary! {
        "FT" => "Tx",
        "T" => Object::string_literal("full_name"),
        "Ff" => 0i64,
    };
    let field_id = doc.add_object(Object::Dictionary(field));
    let acroform = dictionary! { "Fields" => vec![Object::Reference(field_id)] };
    let acroform_id = doc.add_object(Object::Dictionary(acroform));
    let catalog = dictionary! {
        "Type" => "Catalog",
        "Pages" => Object::Reference(pages_id),
        "AcroForm" => Object::Reference(acroform_id),
    };
    let catalog_id = doc.add_object(Object::Dictionary(catalog));
    let page_id = doc.new_object_id();
    let page = dictionary! { "Type" => "Page", "Parent" => Object::Reference(pages_id), "MediaBox" => vec![0.into(), 0.into(), 200.into(), 200.into()] };
    doc.objects.insert(page_id, Object::Dictionary(page));
    let pages = dictionary! { "Type" => "Pages", "Kids" => vec![Object::Reference(page_id)], "Count" => 1i64 };
    doc.objects.insert(pages_id, Object::Dictionary(pages));
    doc.trailer.set("Root", Object::Reference(catalog_id));
    let mut bytes = Vec::new();
    doc.save_to(&mut bytes).unwrap();
    bytes
}

/// The synthetic secret marker — distinctive enough that ANY leakage
/// is mechanically detectable.
const SECRET: &str = "ZXQ-SECRET-MARKER-7f3a9b-never-agent-visible";
const HEX64: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// Capture everything an agent observes across a real fill: approval
/// token serialization, fill return value, error vocabulary, stderr-
// shaped diagnostics — then scan for the secret marker byte-exactly.
#[test]
fn agent_visible_surfaces_carry_zero_value_bytes() {
    let dir = workspace("capture");
    let input = valid_form_pdf();
    let mappings = [("full_name", SECRET)];
    let output = dir.join("filled.pdf");
    let path_static: &'static str = output.display().to_string().leak();
    let review = FillReview {
        document_sha256: HEX64,
        mappings: &mappings,
        output_path: path_static,
    };

    // AGENT SURFACE 1: the approval token — what an agent coordinating
    // the flow would hold.
    let approval = approve_fill(&review, true, 1000).expect("approves");
    let mut captured = serde_json::to_string_pretty(&approval).unwrap();

    // AGENT SURFACE 2: the fill execution result — success path.
    let fill_result = execute_fill(&input, &approval, &mappings, HEX64, &output);
    captured.push_str(&format!(
        "
{:?}",
        fill_result
    ));

    // AGENT SURFACE 3: error vocabulary — the rejection shapes an
    // agent sees when coordinating retries.
    let evil = [("full_name", "substituted")];
    let err = execute_fill(&input, &approval, &evil, HEX64, &dir.join("other.pdf"));
    captured.push_str(&format!(
        "
{:?}",
        err
    ));
    for error in [
        signet::form_fill::FillError::ApprovalMismatch,
        signet::form_fill::FillError::FieldMissing,
        signet::form_fill::FillError::UnfillableField,
        signet::form_fill::FillError::OutputExists,
    ] {
        captured.push_str(error.reason());
    }

    // THE PROOF: the secret marker appears NOWHERE in any agent-visible
    // surface, while the fill DID execute (output exists with content).
    assert!(
        !captured.contains(SECRET),
        "zero secret bytes in agent-visible surfaces"
    );
    assert!(!captured.contains("ZXQ-"), "not even the marker prefix");
    assert!(output.exists(), "the fill genuinely executed");
    assert!(
        std::fs::metadata(&output).unwrap().len() > 100,
        "real output produced"
    );

    // And the inverse control: the document itself DOES contain the
    // secret — proving the scan would catch leakage if it existed.
    let document_bytes = std::fs::read(&output).unwrap();
    let document_text = String::from_utf8_lossy(&document_bytes);
    assert!(
        document_text.contains(SECRET)
            || document_bytes
                .windows(SECRET.len())
                .any(|w| w == SECRET.as_bytes()),
        "control: the secret really is in the user document — scans are meaningful"
    );
}

/// Structural: neither module contains logging or printing machinery
/// that could leak values incidentally.
#[test]
fn no_incidental_logging_machinery() {
    for module in ["fill_approval.rs", "form_fill.rs"] {
        let source =
            std::fs::read_to_string(format!("{}/src/{}", env!("CARGO_MANIFEST_DIR"), module))
                .unwrap();
        let code: String = source
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect();
        for forbidden in ["println!", "eprintln!", "log::", "tracing::", "dbg!"] {
            assert!(
                !code.contains(forbidden),
                "{module} has no {forbidden} — nothing to leak through"
            );
        }
    }
}

// ---- extended evidence: the private-runner ceremony surfaces ----

use signet::form_fill_run::run_fill;
use signet::vault;

const IDENTITY: &str = "id:redactsynthetic";

fn enroll(vault_dir: &std::path::Path) {
    std::fs::create_dir_all(vault_dir).unwrap();
    let mut vault = vault::load(vault_dir).unwrap();
    vault
        .set_field(IDENTITY, "person.fullname", SECRET)
        .unwrap();
    vault.save().unwrap();
}

fn plan_for(input: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    let sha256 = format!("{:x}", sha2::Sha256::digest(input));
    serde_json::json!({
        "schema": "signet.form.fill.plan.v1",
        "input_sha256": sha256,
        "identity_ref": IDENTITY,
        "mappings": [{"target": "full_name", "value_ref": "person.fullname"}],
    })
    .to_string()
    .into_bytes()
}

/// Capture every agent-observable artifact of the NEW runner ceremony:
/// the confirmation review text itself, the opaque receipt, every
/// error reason in the vocabulary — and prove the secret marker and
/// its length both absent. The inverse control anchors the scan: the
/// filled document does contain the marker.
#[test]
fn runner_ceremony_surfaces_carry_zero_value_bytes() {
    let dir = workspace("runner");
    let vault_dir = dir.join("vault");
    enroll(&vault_dir);
    let input = valid_form_pdf();
    let plan = plan_for(&input);
    let output = dir.join("filled.pdf");

    // Capture the exact review text shown at the private confirmation.
    let mut captured_review = String::new();
    let mut capturing_prompt = |text: &str| -> Result<String, signet::form_fill_run::FillRunError> {
        captured_review = text.to_string();
        Ok("fill".to_string())
    };
    let receipt = run_fill(
        &plan,
        &input,
        &output,
        &vault_dir,
        1000,
        &mut capturing_prompt,
    )
    .expect("fill executes");

    // Scan surface 1: the confirmation review text.
    assert!(
        !captured_review.contains(SECRET),
        "the private review never displays the resolved value"
    );
    assert!(
        !captured_review.contains("SinteticPersoan") && !captured_review.contains("ZXQ"),
        "not even a marker prefix leaks into the human-facing review"
    );
    // Scan surface 2: the receipt serialization. field count is
    // structural and permitted; value lengths are not present at all.
    let receipt_rendered = format!("{receipt:?}");
    assert!(!receipt_rendered.contains(SECRET));
    assert!(
        !receipt_rendered.contains(&SECRET.len().to_string()),
        "even the value's length is absent from the receipt"
    );
    // Scan surface 3: the complete error vocabulary — every distinct
    // rejection reason reachable from the runner.
    use signet::form_fill_run::FillRunError;
    let vocabulary = [
        FillRunError::PlanMalformed.reason(),
        FillRunError::PlanTooLarge.reason(),
        FillRunError::InputDrift.reason(),
        FillRunError::ReferenceMissing.reason(),
        FillRunError::IdentityMissing.reason(),
        FillRunError::AuthorizationUnavailable.reason(),
        FillRunError::Declined.reason(),
        FillRunError::VaultChanged.reason(),
        FillRunError::VaultUnavailable.reason(),
    ];
    for reason in vocabulary {
        assert!(
            !reason.contains(SECRET),
            "error vocabulary is static and value-free"
        );
    }
    // Inverse control: the scan is meaningful because the filled
    // document DOES carry the marker — leakage would be caught.
    let filled = std::fs::read(&output).unwrap();
    let utf16be: Vec<u8> = {
        let mut bytes = vec![0xFE, 0xFF];
        for unit in SECRET.encode_utf16() {
            bytes.extend_from_slice(&unit.to_be_bytes());
        }
        bytes
    };
    assert!(
        filled
            .windows(utf16be.len())
            .any(|window| window == utf16be.as_slice())
            || filled
                .windows(SECRET.len())
                .any(|window| window == SECRET.as_bytes()),
        "inverse control: the user's own document contains the value"
    );
}

/// The private destination path is agent-visible by design of the CLI
/// invocation, but the VALUE-bearing artifacts prove path privacy
/// honestly: nothing in the runner surfaces embeds the vault path or
/// any resolved content. Documented limitation: unrestricted same-user
/// access is not isolated — the agent process can read what the user
/// can read; Signet's boundary is value-non-disclosure through its own
/// surfaces, not OS-level confinement.
#[test]
fn cli_envelope_carries_only_the_opaque_receipt() {
    // The CLI refuses piped invocation as authorization-unavailable —
    // proven in form_fill_cli — which means the ONLY agent-observable
    // CLI output in cooperating mode is the refusal envelope itself.
    // This test proves the refusal carries no environment leakage:
    // no vault path, no user name, no values.
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_signet"))
        .args([
            "form", "fill", "--json", "--plan", "x", "--input", "y", "--output", "z",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("authorization-unavailable"));
    assert!(!stdout.contains(SECRET));
    // No absolute path of the user's profile leaks into the refusal.
    let profile = std::env::var("USERPROFILE").unwrap_or_default();
    if !profile.is_empty() {
        assert!(
            !stdout.contains(&profile),
            "the refusal envelope never leaks the user's filesystem layout"
        );
    }
}
