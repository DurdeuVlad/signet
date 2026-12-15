#![cfg(windows)]

//! CLI contract evidence for `form preview` (issue #125 slice B):
//! reference-to-target mapping validation against inspected AcroForms
//! with the privacy boundary proven — no vault unlock, no resolved
//! values, no literal smuggling, no writes without explicit plan-out.

use lopdf::{Document, Object, dictionary};
use std::path::PathBuf;

fn form_pdf(dir: &std::path::Path, extra_readonly: bool) -> PathBuf {
    let mut doc = Document::with_version("1.5");
    let pages_id = doc.new_object_id();
    let field = dictionary! {
        "FT" => "Tx",
        "T" => Object::string_literal("full_name"),
        "Ff" => 2i64,
    };
    let field_id = doc.add_object(Object::Dictionary(field));
    let checkbox = dictionary! {
        "FT" => "Btn",
        "T" => Object::string_literal("consent_checkbox"),
    };
    let checkbox_id = doc.add_object(Object::Dictionary(checkbox));
    let mut field_refs = vec![Object::Reference(field_id), Object::Reference(checkbox_id)];
    if extra_readonly {
        let ro = dictionary! {
            "FT" => "Tx",
            "T" => Object::string_literal("locked_field"),
            "Ff" => 1i64,
        };
        let ro_id = doc.add_object(Object::Dictionary(ro));
        field_refs.push(Object::Reference(ro_id));
    }
    let acroform = dictionary! { "Fields" => field_refs };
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
    let dir = std::env::temp_dir().join(format!("signet-formpreview-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_mapping(dir: &std::path::Path, content: &str) -> PathBuf {
    let path = dir.join("mapping.json");
    std::fs::write(&path, content).unwrap();
    path
}

fn valid_mapping() -> String {
    r#"{"schema":"signet.identity.mapping.v1","identity_ref":"id:synthetic-01","fields":[{"target":"acroform:full_name","value_ref":"person.full_name"}]}"#.to_string()
}

fn cli(args: &[&str]) -> serde_json::Value {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(args)
        .output()
        .unwrap();
    serde_json::from_slice(&output.stdout).unwrap()
}

fn preview(dir: &std::path::Path, mapping_json: &str, extra: &[&str]) -> serde_json::Value {
    let pdf = form_pdf(dir, true);
    let mapping = write_mapping(dir, mapping_json);
    let mut args = vec![
        "form",
        "preview",
        "--json",
        "--input",
        pdf.to_str().unwrap(),
        "--mapping",
        mapping.to_str().unwrap(),
    ];
    args.extend_from_slice(extra);
    cli(&args)
}

#[test]
fn valid_mapping_previews_with_privacy_boundary_exact() {
    let dir = workspace("valid");
    let env = preview(&dir, &valid_mapping(), &[]);
    assert_eq!(env["status"], "success", "{env}");
    assert_eq!(env["operation"], "form-preview");
    let data = &env["data"];
    assert_eq!(data["input_sha256"].as_str().unwrap().len(), 64);
    assert_eq!(data["identity_ref"], "id:synthetic-01");
    assert_eq!(data["identity_existence"], "unknown-until-private-execute");
    assert_eq!(data["fit"], "unknown", "fit is never claimed at preview");
    assert_eq!(data["vault_unlocked"], false);
    assert_eq!(data["values_resolved"], false);
    assert_eq!(
        data["persistent_write"], false,
        "no plan-out means no write"
    );
    let mappings = data["mappings"].as_array().unwrap();
    assert_eq!(mappings.len(), 1);
    assert_eq!(mappings[0]["eligibility"], "eligible");
    assert_eq!(data["all_eligible"], true);
}

#[test]
fn eligibility_is_exact_per_target_shape() {
    let dir = workspace("elig");
    let mapping = r#"{"schema":"signet.identity.mapping.v1","identity_ref":"id:synthetic-01","fields":[
        {"target":"acroform:full_name","value_ref":"person.full_name"},
        {"target":"acroform:missing_field","value_ref":"person.x"},
        {"target":"acroform:consent_checkbox","value_ref":"person.y"},
        {"target":"acroform:locked_field","value_ref":"person.z"}
    ]}"#;
    let env = preview(&dir, mapping, &[]);
    assert_eq!(
        env["status"], "success",
        "ineligible targets are data, not failure: {env}"
    );
    let mappings = env["data"]["mappings"].as_array().unwrap();
    let eligibility: Vec<&str> = mappings
        .iter()
        .map(|m| m["eligibility"].as_str().unwrap())
        .collect();
    assert_eq!(eligibility[0], "eligible");
    assert_eq!(eligibility[1], "target-missing");
    assert_eq!(
        eligibility[2], "target-unsupported-type",
        "checkbox is not fillable text"
    );
    assert_eq!(eligibility[3], "target-read-only");
    assert_eq!(env["data"]["all_eligible"], false, "aggregate honesty");
}

#[test]
fn literal_values_and_smuggling_shapes_reject_distinctly() {
    let cases: Vec<(&str, &str, &str)> = vec![
        (
            "literal",
            r#"{"schema":"signet.identity.mapping.v1","identity_ref":"id:x","fields":[{"target":"acroform:full_name","value_ref":"person.full_name","value":"smuggled"}]}"#,
            "mapping-literal-value-rejected",
        ),
        (
            "dupe",
            r#"{"schema":"signet.identity.mapping.v1","identity_ref":"id:x","fields":[{"target":"acroform:full_name","value_ref":"person.a"},{"target":"acroform:full_name","value_ref":"person.b"}]}"#,
            "mapping-duplicate-target",
        ),
        (
            "schema",
            r#"{"schema":"wrong.v1","identity_ref":"id:x","fields":[{"target":"acroform:full_name","value_ref":"person.a"}]}"#,
            "mapping-unknown-schema",
        ),
        (
            "badref",
            r#"{"schema":"signet.identity.mapping.v1","identity_ref":"id:x","fields":[{"target":"acroform:full_name","value_ref":"person.a.b.c"}]}"#,
            "mapping-invalid-value-ref",
        ),
        (
            "interp",
            r#"{"schema":"signet.identity.mapping.v1","identity_ref":"id:x","fields":[{"target":"acroform:full_name","value_ref":"${person.a}"}]}"#,
            "mapping-invalid-value-ref",
        ),
        (
            "empty",
            r#"{"schema":"signet.identity.mapping.v1","identity_ref":"id:x","fields":[]}"#,
            "mapping-empty",
        ),
    ];
    for (tag, mapping_json, expected) in cases {
        let dir = workspace(tag);
        let env = preview(&dir, mapping_json, &[]);
        assert_eq!(
            env["error"]["code"], expected,
            "case {tag}: exact distinct rejection"
        );
        assert_ne!(env["status"], "success");
    }
}

#[test]
fn plan_out_publishes_atomically_and_existing_destination_refuses() {
    let dir = workspace("planout");
    let plan = dir.join("plan.json");
    let env = preview(
        &dir,
        &valid_mapping(),
        &["--plan-out", plan.to_str().unwrap()],
    );
    assert_eq!(env["status"], "success", "{env}");
    assert_eq!(
        env["data"]["persistent_write"], true,
        "honest write reporting"
    );
    assert!(plan.exists());
    let written: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&plan).unwrap()).unwrap();
    assert_eq!(written["schema"], "signet.form.fill.plan.v1");
    assert_eq!(
        written["input_sha256"], env["data"]["input_sha256"],
        "plan binds the exact input"
    );
    // Second run against the same destination: no overwrite.
    let dir2 = workspace("planout2");
    let pdf2 = form_pdf(&dir2, true);
    let mapping2 = write_mapping(&dir2, &valid_mapping());
    std::fs::copy(&plan, dir2.join("exists.json")).unwrap();
    let occupied = dir2.join("exists.json");
    let env2 = cli(&[
        "form",
        "preview",
        "--json",
        "--input",
        pdf2.to_str().unwrap(),
        "--mapping",
        mapping2.to_str().unwrap(),
        "--plan-out",
        occupied.to_str().unwrap(),
    ]);
    assert_eq!(
        env2["error"]["code"], "plan-out-publish-failed",
        "pre-existing destination refuses without overwrite: {env2}"
    );
    assert_eq!(
        std::fs::read_to_string(&occupied).unwrap(),
        std::fs::read_to_string(&plan).unwrap(),
        "existing file content untouched"
    );
}

#[test]
fn output_carries_no_identity_values_or_secret_shapes() {
    let dir = workspace("scan");
    let env = preview(&dir, &valid_mapping(), &[]);
    let rendered = env.to_string().to_lowercase();
    for marker in ["password", "pin\"", "cnp-value", "secret"] {
        assert!(!rendered.contains(marker), "no {marker} in preview output");
    }
    // The value reference is an opaque reference, never a resolved value.
    assert!(
        rendered.contains("person.full_name"),
        "references echo as references"
    );
    assert_eq!(env["data"]["values_resolved"], false);
}
