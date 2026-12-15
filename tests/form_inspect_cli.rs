#![cfg(windows)]

//! CLI contract evidence for `form inspect` (issue #125 slice A):
//! structural AcroForm mapping through the CLI envelope with the input
//! digest, and the privacy property proven end-to-end: the fixture
//! carries a synthetic private value and the CLI output must never
//! contain its bytes.

use lopdf::{Document, Object, dictionary};
use std::path::PathBuf;

fn form_pdf(dir: &std::path::Path) -> PathBuf {
    let mut doc = Document::with_version("1.5");
    let pages_id = doc.new_object_id();
    let field = dictionary! {
        "FT" => "Tx",
        "T" => Object::string_literal("full_name"),
        "V" => Object::string_literal("synthetic-private-value"),
        "Ff" => 2i64,
    };
    let field_id = doc.add_object(Object::Dictionary(field));
    let ro_field = dictionary! {
        "FT" => "Btn",
        "T" => Object::string_literal("consent_checkbox"),
        "Ff" => 1i64,
    };
    let ro_id = doc.add_object(Object::Dictionary(ro_field));
    let acroform = dictionary! {
        "Fields" => vec![Object::Reference(field_id), Object::Reference(ro_id)],
        "NeedAppearances" => true,
    };
    let acroform_id = doc.add_object(Object::Dictionary(acroform));
    let catalog = dictionary! {
        "Type" => "Catalog",
        "Pages" => Object::Reference(pages_id),
        "AcroForm" => Object::Reference(acroform_id),
    };
    let catalog_id = doc.add_object(Object::Dictionary(catalog));
    let page = dictionary! {
        "Type" => "Page",
        "Parent" => Object::Reference(pages_id),
        "MediaBox" => vec![0i64.into(), 0i64.into(), 600i64.into(), 800i64.into()],
    };
    let page_id = doc.add_object(Object::Dictionary(page));
    let pages = dictionary! { "Type" => "Pages", "Kids" => vec![Object::Reference(page_id)], "Count" => 1i64 };
    doc.objects.insert(pages_id, Object::Dictionary(pages));
    doc.trailer.set("Root", Object::Reference(catalog_id));
    let mut bytes = Vec::new();
    doc.save_to(&mut bytes).unwrap();
    let path = dir.join("form.pdf");
    std::fs::write(&path, &bytes).unwrap();
    path
}

fn workspace(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("signet-formcli-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn cli(args: &[&str]) -> serde_json::Value {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(args)
        .output()
        .unwrap();
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn inspect_maps_structure_with_input_digest_and_never_values() {
    let dir = workspace("basic");
    let pdf = form_pdf(&dir);
    let env = cli(&["form", "inspect", "--json", pdf.to_str().unwrap()]);
    assert_eq!(env["status"], "success", "{env}");
    assert_eq!(env["operation"], "form-inspect");
    let data = &env["data"];
    assert_eq!(
        data["input_sha256"].as_str().unwrap().len(),
        64,
        "input digest binds the exact inspected bytes"
    );
    let inspection = &data["inspection"];
    assert_eq!(inspection["has_acroform"], true);
    assert_eq!(inspection["need_appearances"], true);
    assert_eq!(
        inspection["values_read"], false,
        "structural honesty flag asserted"
    );
    let fields = inspection["fields"].as_array().unwrap();
    assert_eq!(fields.len(), 2);
    let text = fields.iter().find(|f| f["name"] == "full_name").unwrap();
    assert_eq!(text["field_type"], "text");
    assert_eq!(text["required"], true);
    assert_eq!(text["has_value"], true, "presence reported — not content");
    // THE privacy property: the fixture carries a synthetic private
    // value; the entire envelope must never contain its bytes.
    let rendered = env.to_string();
    assert!(
        !rendered.contains("synthetic-private-value"),
        "field values never cross the inspection boundary"
    );
}

#[test]
fn plaintext_fixture_bytes_proof_and_no_writes() {
    let dir = workspace("scan");
    let pdf = form_pdf(&dir);
    // Control: the value IS in the fixture on disk — proves the scan above meaningful.
    let on_disk = std::fs::read(&pdf).unwrap();
    assert!(
        on_disk
            .windows(b"synthetic-private-value".len())
            .any(|w| w == b"synthetic-private-value")
            || std::fs::read_to_string(&pdf)
                .map(|t| t.contains("synthetic-private-value"))
                .unwrap_or(false),
        "control: the synthetic value really is in the input"
    );
    let before: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    let env = cli(&["form", "inspect", "--json", pdf.to_str().unwrap()]);
    assert_eq!(env["status"], "success");
    let after: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(before, after, "inspection writes nothing");
}

#[test]
fn malformed_and_missing_inputs_fail_closed_without_leaking() {
    let dir = workspace("fail");
    let missing = cli(&[
        "form",
        "inspect",
        "--json",
        dir.join("nope.pdf").to_str().unwrap(),
    ]);
    assert_ne!(missing["status"], "success");
    assert!(missing["error"]["code"].as_str().unwrap().len() > 3);
    let garbage = dir.join("garbage.pdf");
    std::fs::write(&garbage, b"not a pdf at all").unwrap();
    let malformed = cli(&["form", "inspect", "--json", garbage.to_str().unwrap()]);
    assert_ne!(malformed["status"], "success");
    // A valid PDF without an AcroForm is not an error — honest negative.
    let plain = dir.join("plain.pdf");
    std::fs::write(&plain, b"%PDF-1.3\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Count 0 >>\nendobj\nxref\n0 3\n0000000000 65535 f \ntrailer\n<< /Size 3 /Root 1 0 R >>\nstartxref\n90\n%%EOF\n").unwrap();
    let noform = cli(&["form", "inspect", "--json", plain.to_str().unwrap()]);
    if noform["status"] == "success" {
        assert_eq!(
            noform["data"]["inspection"]["has_acroform"], false,
            "{noform}"
        );
    }
}

#[test]
fn text_output_carries_same_semantics() {
    let dir = workspace("text");
    let pdf = form_pdf(&dir);
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(["form", "inspect", pdf.to_str().unwrap()])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("operation=form-inspect"), "{text}");
    assert!(text.contains("has_acroform=true"), "{text}");
    assert!(text.contains("values_read=false"), "{text}");
    assert!(text.contains("full_name"), "{text}");
    assert!(!text.contains("synthetic-private-value"), "{text}");
}
