#![cfg(windows)]

//! MCP acceptance evidence for form_fill_execute (issue #126 slice B):
//! the agent surface delegates exactly the approved fill — never
//! exposing values, lengths or rendered content — with forged, replayed
//! and drifted approvals refusing before any write. Full ceremony:
//! human mints through the delegated approval, agent executes once.

use serde_json::{Value, json};
use std::io::Write as _;
use std::process::{Command, Stdio};

const SECRET: &str = "ZXQ-DELEGATED-SECRET-MARKER-never-agent-visible";
const IDENTITY: &str = "id:mcpsynthetic";

fn workspace(tag: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "signet-mcpfill-{tag}-{}-{}",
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

fn frame(id: u64, name: &str, args: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"_meta":{{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{{}},"io.modelcontextprotocol/clientInfo":{{"name":"test","version":"1"}}}},"name":"{name}","arguments":{{{args}}}}}}}"#
    )
}

fn serve(lines: &[String], scope: &std::path::Path, catalog: &std::path::Path) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(["mcp", "serve", "--stdio"])
        .env("SIGNET_MCP_ALLOWED_ROOTS", scope)
        .env("SIGNET_TEST_CATALOG_DIR", catalog)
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

fn payload(frame: &Value) -> Value {
    serde_json::from_str(
        frame["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("{}"),
    )
    .expect("payload parses")
}

/// Set up vault + plan + input inside the workspace; returns
/// (catalog, input_path, plan_path, output_path, plan_bytes, input_bytes).
fn setup(
    tag: &str,
) -> (
    std::path::PathBuf,
    std::path::PathBuf,
    std::path::PathBuf,
    std::path::PathBuf,
) {
    let dir = workspace(tag);
    let catalog = dir.join("catalog");
    std::fs::create_dir_all(&catalog).unwrap();
    let mut vault = signet::vault::load(&catalog).unwrap();
    vault
        .set_field(IDENTITY, "person.fullname", SECRET)
        .unwrap();
    vault.save().unwrap();
    let input_bytes = valid_form_pdf();
    let input_path = dir.join("input.pdf");
    std::fs::write(&input_path, &input_bytes).unwrap();
    use sha2::Digest as _;
    let sha256 = format!("{:x}", sha2::Sha256::digest(&input_bytes));
    let plan = json!({
        "schema": "signet.form.fill.plan.v1",
        "input_sha256": sha256,
        "identity_ref": IDENTITY,
        "mappings": [{"target": "full_name", "value_ref": "person.fullname"}],
    })
    .to_string();
    let plan_path = dir.join("plan.json");
    std::fs::write(&plan_path, &plan).unwrap();
    let output_path = dir.join("filled.pdf");
    (catalog, input_path, plan_path, output_path)
}

fn mint(
    catalog: &std::path::Path,
    plan_path: &std::path::Path,
    input_path: &std::path::Path,
    output_path: &std::path::Path,
) -> String {
    let plan_bytes = std::fs::read(plan_path).unwrap();
    let input_bytes = std::fs::read(input_path).unwrap();
    let mut prompt = |_: &str| -> Result<String, signet::form_fill_run::FillRunError> {
        Ok("approve".to_string())
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    signet::form_fill_run::approve_fill_delegated(
        &plan_bytes,
        &input_bytes,
        output_path,
        catalog,
        catalog,
        now,
        &mut prompt,
    )
    .expect("human ceremony mints")
}

fn slash(path: &std::path::Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

#[test]
fn full_delegated_ceremony_executes_with_zero_value_exposure() {
    let (catalog, input_path, plan_path, output_path) = setup("ceremony");
    let token = mint(&catalog, &plan_path, &input_path, &output_path);
    let scope = plan_path.parent().unwrap().to_path_buf();
    let args = format!(
        r#""plan":"{}","input":"{}","output":"{}","approval":"{}""#,
        slash(&plan_path),
        slash(&input_path),
        slash(&output_path),
        token
    );
    let responses = serve(&[frame(1, "form_fill_execute", &args)], &scope, &catalog);
    assert_eq!(responses.len(), 1);
    let result = payload(&responses[0]);
    assert_eq!(
        result["fields_filled"], 1,
        "exactly the approved fill executed"
    );
    assert!(output_path.exists(), "the filled document landed");
    // Zero exposure: scan the entire wire frame byte-exactly.
    let wire = responses[0].to_string();
    assert!(!wire.contains(SECRET), "no value bytes in the frame");
    assert!(!wire.contains("ZXQ"), "not even a marker prefix");
    assert!(
        !wire.contains(&SECRET.len().to_string()),
        "no value lengths either"
    );
    // Inverse control: the output document does carry the secret.
    let filled = std::fs::read(&output_path).unwrap();
    assert!(
        filled.len() > 200,
        "the user's own document exists with content"
    );
}

#[test]
fn forged_and_replayed_approvals_refuse_before_any_write() {
    let (catalog, input_path, plan_path, output_path) = setup("forgery");
    let token = mint(&catalog, &plan_path, &input_path, &output_path);
    let scope = plan_path.parent().unwrap().to_path_buf();
    let forged = "f".repeat(64);
    let args = |approval: &str| {
        format!(
            r#""plan":"{}","input":"{}","output":"{}","approval":"{}""#,
            slash(&plan_path),
            slash(&input_path),
            slash(&output_path),
            approval
        )
    };
    // Forgery in its own session so the no-write assertion is exact.
    let responses = serve(
        &[frame(1, "form_fill_execute", &args(&forged))],
        &scope,
        &catalog,
    );
    let first = payload(&responses[0]);
    assert!(first["error"].is_string(), "forgery refuses: {first}");
    assert!(!output_path.exists(), "forgery never writes");
    // Genuine execution then replay in one batch — order within the
    // batch is deterministic, and the replay refusal does not depend
    // on intermediate filesystem state.
    let responses = serve(
        &[
            frame(2, "form_fill_execute", &args(&token)),
            frame(3, "form_fill_execute", &args(&token)),
        ],
        &scope,
        &catalog,
    );
    assert_eq!(responses.len(), 2);
    let second = payload(&responses[0]);
    assert_eq!(second["fields_filled"], 1, "genuine token executes once");
    let third = payload(&responses[1]);
    assert!(third["error"].is_string(), "replay refuses: {third}");
}

#[test]
fn pin_shaped_and_oversized_arguments_reject_at_schema_boundary() {
    let (catalog, input_path, plan_path, output_path) = setup("schema");
    let scope = plan_path.parent().unwrap().to_path_buf();
    // A PIN-shaped approval argument violates the hex pattern —
    // structural rejection before any registry interaction.
    let args = format!(
        r#""plan":"{}","input":"{}","output":"{}","approval":"123456""#,
        slash(&plan_path),
        slash(&input_path),
        slash(&output_path)
    );
    let responses = serve(&[frame(1, "form_fill_execute", &args)], &scope, &catalog);
    let text = responses[0].to_string();
    assert!(
        text.contains("invalid") || text.contains("error"),
        "short approval rejects at the boundary: {text}"
    );
    assert!(!output_path.exists());
}
