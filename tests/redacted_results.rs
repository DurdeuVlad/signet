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
