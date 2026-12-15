#![cfg(windows)]

//! MCP acceptance evidence for form_inspect/form_preview (issue #125
//! slice C): privacy boundary through the agent surface — no values,
//! no vault access, literal smuggling rejected, scope fail-closed.

use lopdf::{Document, Object, dictionary};
use std::{
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
};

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
    let acroform = dictionary! { "Fields" => vec![Object::Reference(field_id)] };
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
    let dir = std::env::temp_dir().join(format!("signet-mcpform-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn frame(id: u64, name: &str, args: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"_meta":{{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{{}},"io.modelcontextprotocol/clientInfo":{{"name":"test","version":"1"}}}},"name":"{name}","arguments":{{{args}}}}}}}"#
    )
}

fn serve(lines: &[String], scope: &std::path::Path) -> Vec<serde_json::Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(["mcp", "serve", "--stdio"])
        .env("SIGNET_MCP_ALLOWED_ROOTS", scope)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all((lines.join("\n") + "\n").as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect()
}

fn payload(frame: &serde_json::Value) -> serde_json::Value {
    serde_json::from_str(
        frame["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("{}"),
    )
    .expect("payload parses")
}

const MAPPING: &str = r#"{"schema":"signet.identity.mapping.v1","identity_ref":"id:synthetic-01","fields":[{"target":"acroform:full_name","value_ref":"person.full_name"}]}"#;

#[test]
fn form_inspect_maps_structure_and_never_values() {
    let dir = workspace("inspect");
    let pdf = form_pdf(&dir);
    let good = pdf.to_string_lossy().replace('\\', "/");
    let responses = serve(
        &[frame(1, "form_inspect", &format!(r#""path":"{good}""#))],
        &dir,
    );
    assert_eq!(responses.len(), 1);
    let data = payload(&responses[0]);
    assert_eq!(data["inspection"]["has_acroform"], true);
    assert_eq!(data["input_sha256"].as_str().unwrap().len(), 64);
    assert_eq!(data["values_read"], false);
    assert_eq!(data["vault_unlocked"], false);
    let rendered = responses[0].to_string();
    assert!(
        !rendered.contains("synthetic-private-value"),
        "field values never cross the MCP boundary: {rendered}"
    );
    assert!(rendered.contains("full_name"), "structure maps");
}

#[test]
fn form_preview_validates_mapping_with_privacy_exact() {
    let dir = workspace("preview");
    let pdf = form_pdf(&dir);
    let mapping = dir.join("mapping.json");
    std::fs::write(&mapping, MAPPING).unwrap();
    let good_pdf = pdf.to_string_lossy().replace('\\', "/");
    let good_map = mapping.to_string_lossy().replace('\\', "/");
    let responses = serve(
        &[frame(
            1,
            "form_preview",
            &format!(r#""input":"{good_pdf}","mapping":"{good_map}""#),
        )],
        &dir,
    );
    let data = payload(&responses[0]);
    assert_eq!(data["identity_existence"], "unknown-until-private-execute");
    assert_eq!(data["fit"], "unknown");
    assert_eq!(data["vault_unlocked"], false);
    assert_eq!(data["values_resolved"], false);
    assert_eq!(
        data["persistent_write"], false,
        "no plan-out means no write"
    );
    assert_eq!(data["mappings"][0]["eligibility"], "eligible");
    // Literal smuggling through the agent surface rejects distinctly.
    let evil = dir.join("evil.json");
    std::fs::write(&evil, r#"{"schema":"signet.identity.mapping.v1","identity_ref":"id:x","fields":[{"target":"acroform:full_name","value_ref":"person.x","value":"smuggled"}]}"#).unwrap();
    let good_evil = evil.to_string_lossy().replace('\\', "/");
    let responses2 = serve(
        &[frame(
            1,
            "form_preview",
            &format!(r#""input":"{good_pdf}","mapping":"{good_evil}""#),
        )],
        &dir,
    );
    assert!(
        responses2[0]
            .to_string()
            .contains("mapping-literal-value-rejected"),
        "literal smuggling rejects exactly through MCP: {}",
        responses2[0]
    );
}

#[test]
fn scope_violations_fail_closed_and_no_write_tools_exist() {
    let dir = workspace("scope");
    let responses = serve(
        &[
            frame(1, "form_inspect", r#""path":"C:/Windows/not-real.pdf""#),
            frame(2, "form_fill_execute", r#""plan":"x""#),
        ],
        &dir,
    );
    assert_eq!(responses.len(), 2);
    assert!(
        responses[0].to_string().contains("path-out-of-scope"),
        "out-of-scope fails closed: {}",
        responses[0]
    );
    // form_fill_execute now legitimately exists with its approval
    // ceremony (issue #126) — probing it without valid arguments is
    // refused at the parameter boundary, never executed.
    let refusal = responses[1].to_string();
    assert!(
        refusal.contains("invalid-tool-arguments") || refusal.contains("-32602"),
        "execute exists but refuses invalid invocations at the boundary: {refusal}"
    );
}

#[test]
fn plan_out_publishes_atomically_through_scoped_destination() {
    let dir = workspace("planout");
    let pdf = form_pdf(&dir);
    let mapping = dir.join("mapping.json");
    std::fs::write(&mapping, MAPPING).unwrap();
    let plan = dir.join("plan.json");
    let fmt = |p: &PathBuf| p.to_string_lossy().replace('\\', "/");
    let responses = serve(
        &[frame(
            1,
            "form_preview",
            &format!(
                r#""input":"{}","mapping":"{}","plan_out":"{}""#,
                fmt(&pdf),
                fmt(&mapping),
                fmt(&plan)
            ),
        )],
        &dir,
    );
    let data = payload(&responses[0]);
    assert_eq!(data["persistent_write"], true, "honest write reporting");
    assert!(plan.exists(), "canonical plan publishes");
    let written: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&plan).unwrap()).unwrap();
    assert_eq!(written["schema"], "signet.form.fill.plan.v1");
    assert_eq!(
        written["input_sha256"], data["input_sha256"],
        "plan binds exact input"
    );
}
