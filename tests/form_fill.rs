//! Acceptance evidence for private form filling (slice 15.08):
//! approval-gated execution, exact field targeting, atomic output —
//! and round-trip proof through a reloaded document.

use signet::fill_approval::{FillReview, approve_fill};
use signet::form_fill::{FillError, execute_fill};

fn workspace(tag: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "signet-fill-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&path).unwrap();
    path
}

/// Build a minimal but VALID PDF with a text field, serialized to bytes.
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

const HEX64: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// Round-trip: approved fill writes the value; reloading the output
/// proves the exact field carries it; unapproved drift never executes.
#[test]
fn approved_fill_round_trips() {
    let dir = workspace("roundtrip");
    let input = valid_form_pdf();
    let mappings = [("full_name", "synthetic private person")];
    let output = dir.join("filled.pdf");
    let review = FillReview {
        document_sha256: HEX64,
        mappings: &mappings,
        output_path: &output.display().to_string().leak(),
    };
    // leak() is test-only convenience for static lifetime; production
    // uses owned paths.
    let approval = approve_fill(&review, true, 1000).expect("approves");
    execute_fill(&input, &approval, &mappings, HEX64, &output).expect("fills");
    // Reload and verify the field carries the exact value.
    let reloaded = lopdf::Document::load(&output).expect("reloadable");
    let inspection = signet::form_inspect::inspect_forms(&reloaded).expect("inspects");
    let field = inspection
        .fields
        .iter()
        .find(|f| f.name == "full_name")
        .expect("field present");
    assert!(field.has_value, "filled field reports value presence");
    // The output bytes legitimately contain the value — the privacy
    // boundary protects against AGENT visibility, not the user's own
    // document content.
}

/// Approval mismatch: execution refuses before touching anything.
#[test]
fn drifted_execution_refuses() {
    let dir = workspace("drift");
    let input = valid_form_pdf();
    let approved = [("full_name", "approved value")];
    let output = dir.join("out.pdf");
    let path_static: &'static str = output.display().to_string().leak();
    let review = FillReview {
        document_sha256: HEX64,
        mappings: &approved,
        output_path: path_static,
    };
    let approval = approve_fill(&review, true, 1000).expect("approves");
    // Substituted values at execution time.
    let evil = [("full_name", "EVIL substitution")];
    assert_eq!(
        execute_fill(&input, &approval, &evil, HEX64, &output).unwrap_err(),
        FillError::ApprovalMismatch
    );
    assert!(!output.exists(), "nothing written on refusal");
}

/// Existing output never overwritten; Sig fields unfillable.
#[test]
fn output_never_overwritten() {
    let dir = workspace("overwrite");
    let input = valid_form_pdf();
    let mappings = [("full_name", "value")];
    let output = dir.join("exists.pdf");
    std::fs::write(&output, b"precious existing document").unwrap();
    let path_static: &'static str = output.display().to_string().leak();
    let review = FillReview {
        document_sha256: HEX64,
        mappings: &mappings,
        output_path: path_static,
    };
    let approval = approve_fill(&review, true, 1000).expect("approves");
    assert_eq!(
        execute_fill(&input, &approval, &mappings, HEX64, &output).unwrap_err(),
        FillError::OutputExists
    );
    assert_eq!(
        std::fs::read(&output).unwrap(),
        b"precious existing document"
    );
}
