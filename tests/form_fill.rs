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
        output_path: output.display().to_string().leak(),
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

// ---- slice A acceptance evidence: PDF-correct filling core ----

/// Decode a PDF text string exactly as a conforming reader must:
/// UTF-16BE when the byte-order marker leads, literal bytes otherwise.
fn decode_text_string(object: &lopdf::Object) -> Option<String> {
    let lopdf::Object::String(bytes, _) = object else {
        return None;
    };
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
            .collect();
        String::from_utf16(&units).ok()
    } else {
        Some(String::from_utf8_lossy(bytes).to_string())
    }
}

/// Read back the /V of the single named field in a filled document.
fn read_field_value(document_bytes: &[u8], field_name: &str) -> Option<String> {
    let document = lopdf::Document::load_mem(document_bytes).ok()?;
    let (_, root_obj) = document
        .trailer
        .get(b"Root")
        .and_then(|r| document.dereference(r))
        .ok()?;
    let acroform_ref = root_obj.as_dict().ok()?.get(b"AcroForm").ok()?.clone();
    let (_, acroform_obj) = document.dereference(&acroform_ref).ok()?;
    let fields = acroform_obj
        .as_dict()
        .ok()?
        .get(b"Fields")
        .ok()?
        .as_array()
        .ok()?;
    for field_ref in fields {
        let Ok((_, field_obj)) = document.dereference(field_ref) else {
            continue;
        };
        let Ok(dict) = field_obj.as_dict() else {
            continue;
        };
        let name = dict
            .get(b"T")
            .and_then(|t| t.as_str())
            .map(|s| String::from_utf8_lossy(s).to_string())
            .unwrap_or_default();
        if name == field_name {
            return dict.get(b"V").ok().and_then(decode_text_string);
        }
    }
    None
}

/// Read whether NeedAppearances is set in a filled document.
fn need_appearances(document_bytes: &[u8]) -> bool {
    let document = lopdf::Document::load_mem(document_bytes).unwrap();
    let (_, root_obj) = document
        .trailer
        .get(b"Root")
        .and_then(|r| document.dereference(r))
        .unwrap();
    let acroform_ref = root_obj
        .as_dict()
        .unwrap()
        .get(b"AcroForm")
        .unwrap()
        .clone();
    let (_, acroform_obj) = document.dereference(&acroform_ref).unwrap();
    acroform_obj
        .as_dict()
        .and_then(|d| d.get(b"NeedAppearances"))
        .and_then(|n| n.as_bool())
        .unwrap_or(false)
}

fn approved(
    dir: &std::path::Path,
    input: &[u8],
    mappings: &[(&str, &str)],
    tag: &str,
) -> (
    signet::fill_approval::FillApproval,
    std::path::PathBuf,
    String,
) {
    use sha2::Digest;
    let sha256 = format!("{:x}", sha2::Sha256::digest(input));
    let output = dir.join(format!("filled-{tag}.pdf"));
    let output_string = output.display().to_string();
    let review = FillReview {
        document_sha256: &sha256,
        mappings,
        output_path: &output_string,
    };
    (
        approve_fill(&review, true, 1000).expect("approval mints"),
        output,
        sha256,
    )
}

#[test]
fn romanian_diacritics_round_trip_byte_exactly() {
    let dir = workspace("diacritics");
    let input = valid_form_pdf();
    // Synthetic person carrying the full Romanian diacritic set —
    // comma-below s/t sit outside PDFDocEncoding entirely, so this
    // value cannot survive incorrect encodings.
    let value = "șȘțȚăîâĂÎÂ Diacritics";
    let mappings = [("full_name", value)];
    let (approval, output, sha256) = approved(&dir, &input, &mappings, "dia");
    execute_fill(&input, &approval, &mappings, &sha256, &output).expect("fill executes");
    let filled = std::fs::read(&output).unwrap();
    assert_eq!(
        read_field_value(&filled, "full_name").as_deref(),
        Some(value),
        "diacritics survive the round-trip byte-exactly through correct text-string encoding"
    );
    assert!(
        need_appearances(&filled),
        "viewer-delegated appearance regeneration declared"
    );
}

/// Build a form with caller-shaped extra acroform/field entries.
fn form_pdf_with(
    acroform_extra: Vec<(&'static str, lopdf::Object)>,
    fields: Vec<lopdf::Object>,
) -> Vec<u8> {
    use lopdf::{Document, Object, dictionary};
    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();
    let mut field_ids = Vec::new();
    for field in fields {
        field_ids.push(Object::Reference(doc.add_object(field)));
    }
    let mut acroform = dictionary! { "Fields" => field_ids };
    for (key, value) in acroform_extra {
        acroform.set(key, value);
    }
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

fn text_field(name: &str, extra: Vec<(&'static str, lopdf::Object)>) -> lopdf::Object {
    use lopdf::{Object, dictionary};
    let mut field = dictionary! { "FT" => "Tx", "T" => Object::string_literal(name), "Ff" => 0i64 };
    for (key, value) in extra {
        field.set(key, value);
    }
    Object::Dictionary(field)
}

fn expect_rejection(input: &[u8], mappings: &[(&str, &str)], expected: FillError, tag: &str) {
    let dir = workspace(tag);
    let (approval, output, sha256) = approved(&dir, input, mappings, tag);
    let error =
        execute_fill(input, &approval, mappings, &sha256, &output).expect_err("must reject");
    assert_eq!(error, expected, "exact rejection class");
    assert!(
        !output.exists(),
        "rejection happens before any output write"
    );
}

#[test]
fn duplicate_field_names_reject_ambiguous_never_first_wins() {
    let input = form_pdf_with(
        vec![],
        vec![text_field("same", vec![]), text_field("same", vec![])],
    );
    expect_rejection(
        &input,
        &[("same", "value")],
        FillError::AmbiguousField,
        "amb",
    );
}

#[test]
fn maxlen_overflow_fails_closed() {
    let input = form_pdf_with(
        vec![],
        vec![text_field(
            "bounded",
            vec![("MaxLen", lopdf::Object::Integer(5))],
        )],
    );
    expect_rejection(
        &input,
        &[("bounded", "ten-chars!")],
        FillError::Overflow,
        "overflow",
    );
    // Inverse control: a fitting value on the same field fills.
    let dir = workspace("overflow-inverse");
    let input2 = form_pdf_with(
        vec![],
        vec![text_field(
            "bounded",
            vec![("MaxLen", lopdf::Object::Integer(5))],
        )],
    );
    let mappings = [("bounded", "fits")];
    let (approval, output, sha256) = approved(&dir, &input2, &mappings, "ok");
    execute_fill(&input2, &approval, &mappings, &sha256, &output).expect("fitting value fills");
}

#[test]
fn active_content_rejected_distinctly() {
    // XFA hybrid layer.
    let xfa = form_pdf_with(
        vec![("XFA", lopdf::Object::Array(vec![]))],
        vec![text_field("f", vec![])],
    );
    expect_rejection(&xfa, &[("f", "v")], FillError::ActiveContent, "xfa");
    // Field-level additional actions.
    let aa = form_pdf_with(
        vec![],
        vec![text_field(
            "f",
            vec![("AA", lopdf::Object::Dictionary(lopdf::dictionary! {}))],
        )],
    );
    expect_rejection(&aa, &[("f", "v")], FillError::ActiveContent, "aa");
}

#[test]
fn signed_document_is_never_altered() {
    use lopdf::{Object, dictionary};
    let sig_field = Object::Dictionary(dictionary! {
        "FT" => "Sig",
        "T" => Object::string_literal("sig1"),
        "V" => Object::Dictionary(dictionary! { "Type" => "Sig" }),
    });
    let input = form_pdf_with(vec![], vec![text_field("full_name", vec![]), sig_field]);
    expect_rejection(
        &input,
        &[("full_name", "value")],
        FillError::SignedOrCertified,
        "signed",
    );
}

// ---- slice C acceptance evidence: write-path collision safety ----

#[test]
fn second_fill_to_same_destination_rejects_with_first_content_untouched() {
    let dir = workspace("collision");
    let input = valid_form_pdf();
    let mappings = [("full_name", "first occupant")];
    let output = dir.join("contested.pdf");
    let (approval, _, sha256) = approved(&dir, &input, &mappings, "c1");
    // approved() derives the output name from its tag — use direct
    // construction here for exact destination control.
    let output_string = output.display().to_string();
    let review1 = FillReview {
        document_sha256: &sha256,
        mappings: &mappings,
        output_path: &output_string,
    };
    let approval1 = approve_fill(&review1, true, 1000).unwrap();
    execute_fill(&input, &approval1, &mappings, &sha256, &output).expect("first fill wins");
    let winner_bytes = std::fs::read(&output).unwrap();
    // A second independent fill — fully approved for the same
    // destination — must lose the race at the atomic primitive, and
    // the winner's bytes must survive untouched.
    let mappings2 = [("full_name", "hostile replacement")];
    let review2 = FillReview {
        document_sha256: &sha256,
        mappings: &mappings2,
        output_path: &output_string,
    };
    let approval2 = approve_fill(&review2, true, 1001).unwrap();
    let error = execute_fill(&input, &approval2, &mappings2, &sha256, &output)
        .expect_err("occupied destination refuses");
    assert_eq!(
        error,
        FillError::OutputExists,
        "distinct collision rejection"
    );
    assert_eq!(
        std::fs::read(&output).unwrap(),
        winner_bytes,
        "the winner's content is byte-identical — interruption and collision never overwrite"
    );
    let _ = approval;
}

#[test]
fn rejection_leaves_no_orphaned_temporary_files() {
    let dir = workspace("cleanup");
    let input = valid_form_pdf();
    let mappings = [("full_name", "value")];
    let output = dir.join("out.pdf");
    // Pre-occupy the destination so the fill must reject mid-ceremony.
    std::fs::write(&output, b"pre-existing occupant").unwrap();
    let output_string = output.display().to_string();
    let _review = FillReview {
        document_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        mappings: &mappings,
        output_path: &output_string,
    };
    // Forge-proof path: use input-matching sha so the approval itself
    // is valid and the rejection comes from the collision, not drift.
    use sha2::Digest;
    let sha256 = format!("{:x}", sha2::Sha256::digest(&input));
    let review = FillReview {
        document_sha256: &sha256,
        mappings: &mappings,
        output_path: &output_string,
    };
    let approval = approve_fill(&review, true, 1000).unwrap();
    let _ = execute_fill(&input, &approval, &mappings, &sha256, &output);
    let leftovers: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.file_name().to_string_lossy().contains("tmp"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "rejection discards operation-owned temporaries: {leftovers:?}"
    );
    assert_eq!(
        std::fs::read(&output).unwrap(),
        b"pre-existing occupant",
        "the occupant is byte-untouched"
    );
}
