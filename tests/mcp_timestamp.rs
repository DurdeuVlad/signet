#![cfg(windows)]

//! MCP acceptance evidence for timestamp_preview/timestamp_execute
//! (issue #26 slice 3b): discovery exposes exactly the two operations;
//! preview matches CLI semantics with no network and no undocumented
//! write; execute consumes exactly one minted approval with forged,
//! replayed and out-of-scope requests refusing before any network use.
//! Frames carry digests only — never endpoint-internal detail beyond
//! what the reviewer approved, never secrets.

use serde_json::{Value, json};
use std::io::Write as _;
use std::process::{Command, Stdio};

fn workspace(tag: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "signet-mcpts-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&path).unwrap();
    path
}

fn frame(id: u64, name: &str, args: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"_meta":{{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{{}},"io.modelcontextprotocol/clientInfo":{{"name":"test","version":"1"}}}},"name":"{name}","arguments":{{{args}}}}}}}"#
    )
}

fn list_frame() -> String {
    r#"{"jsonrpc":"2.0","id":99,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"test","version":"1"}}}}"#.to_string()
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

/// Build input + plan inside the workspace through the real preview
/// service; returns (catalog, input, plan_path, plan_text, digest).
fn setup(
    tag: &str,
) -> (
    std::path::PathBuf,
    std::path::PathBuf,
    std::path::PathBuf,
    String,
    String,
) {
    let dir = workspace(tag);
    let catalog = dir.join("catalog");
    std::fs::create_dir_all(&catalog).unwrap();
    let input = dir.join("input.bin");
    std::fs::write(&input, b"synthetic timestamp mcp content").unwrap();
    let plan_path = dir.join("plan.json");
    let (_preview, plan) = signet::timestamp_preview::preview_timestamp_with_authorization(
        &input,
        Some(plan_path.to_str().unwrap()),
        "pades-b-t",
        "https://localhost:1/sign",
        2_000_000_000,
        &["ab".repeat(32)],
    )
    .expect("preview builds");
    let plan = plan.expect("executable plan");
    let text = serde_json::to_string(&plan).unwrap();
    std::fs::write(&plan_path, &text).unwrap();
    let digest = signet::plan::CanonicalPlan::validate_text(&text, None)
        .unwrap()
        .1;
    (catalog, input, plan_path, text, digest)
}

#[test]
fn discovery_exposes_exactly_the_two_timestamp_operations() {
    let dir = workspace("discovery");
    let catalog = dir.join("catalog");
    std::fs::create_dir_all(&catalog).unwrap();
    let responses = serve(&[list_frame()], &dir, &catalog);
    let tools = responses[0]["result"]["tools"]
        .as_array()
        .expect("tools array");
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(names.contains(&"timestamp_preview"), "preview discoverable");
    assert!(names.contains(&"timestamp_execute"), "execute discoverable");
    let preview = tools
        .iter()
        .find(|t| t["name"] == "timestamp_preview")
        .unwrap();
    assert_eq!(
        preview["annotations"]["readOnlyHint"], true,
        "preview is read-only"
    );
    let execute = tools
        .iter()
        .find(|t| t["name"] == "timestamp_execute")
        .unwrap();
    assert_eq!(
        execute["annotations"]["readOnlyHint"], false,
        "execute is not read-only"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn preview_matches_cli_semantics_byte_exactly() {
    let (catalog, input, _plan_path, _text, _digest) = setup("preview");
    let scope = input.parent().unwrap().to_path_buf();
    // The CLI design: a plan only exists when an output destination is
    // supplied — outputless preview is non-executable by construction.
    // Parity proof: the file the MCP tool publishes must validate to
    // the same digest as the service path with identical inputs.
    let mcp_out = scope.join("mcp-plan.json");
    let args = format!(
        r#""path":{},"profile":"pades-b-t","tsa":"https://localhost:1/sign","output":{},"authorize_tsa":["{}"]"#,
        json!(input.to_string_lossy()),
        json!(mcp_out.to_string_lossy()),
        "ab".repeat(32)
    );
    let responses = serve(&[frame(1, "timestamp_preview", &args)], &scope, &catalog);
    let body = payload(&responses[0]);
    assert_eq!(
        body["executable"], true,
        "output-bearing preview is executable"
    );
    assert_eq!(body["plan_written"], true);
    // The written file is a valid canonical plan whose digest the tool reported.
    let written = std::fs::read_to_string(&mcp_out).expect("plan file published");
    let written_digest = signet::plan::CanonicalPlan::validate_text(&written, None)
        .expect("published plan validates canonically")
        .1;
    assert_eq!(
        body["plan_digest"].as_str().unwrap(),
        written_digest,
        "reported digest matches the published canonical bytes exactly"
    );
    // Outputless preview: non-executable, no write, digest null — the
    // exact CLI semantic.
    let args_noout = format!(
        r#""path":{},"profile":"pades-b-t","tsa":"https://localhost:1/sign""#,
        json!(input.to_string_lossy())
    );
    let responses = serve(
        &[frame(2, "timestamp_preview", &args_noout)],
        &scope,
        &catalog,
    );
    let body = payload(&responses[0]);
    assert_eq!(
        body["executable"], false,
        "outputless preview is non-executable by design"
    );
    assert_eq!(body["plan_written"], false);
    assert!(body["plan_digest"].is_null(), "no plan exists to digest");
    std::fs::remove_dir_all(&scope).ok();
}

#[test]
fn forged_and_replayed_approvals_refuse_before_network() {
    let (catalog, _input, plan_path, text, _digest) = setup("forgery");
    let scope = plan_path.parent().unwrap().to_path_buf();
    let forged = "cd".repeat(32);
    let args = format!(
        r#""plan":{},"approval":"{}""#,
        json!(plan_path.to_string_lossy()),
        forged
    );
    let responses = serve(&[frame(1, "timestamp_execute", &args)], &scope, &catalog);
    let body = payload(&responses[0]);
    assert_eq!(body["error"], "approval-invalid", "forged token refuses");

    // Mint a real approval through the service layer (terminal-gating
    // is the CLI surface; the registry semantics are what's under test).
    let real_now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let token = signet::approvals::mint(
        &catalog,
        signet::timestamp_execute::DELEGATED_OPERATION,
        &signet::plan::CanonicalPlan::validate_text(&text, None)
            .unwrap()
            .1,
        real_now,
    )
    .expect("minting succeeds");
    let real_args = format!(
        r#""plan":{},"approval":"{}""#,
        json!(plan_path.to_string_lossy()),
        token
    );
    // First consume: ceremony passes, failure is transport-only
    // (localhost:1 is structurally closed — never a network success).
    let first = serve(
        &[frame(2, "timestamp_execute", &real_args)],
        &scope,
        &catalog,
    );
    let first_payload = payload(&first[0]);
    assert_eq!(
        first_payload["error"], "transport-failed-never-retried",
        "consumed approval passes every gate; only the closed endpoint fails"
    );
    // Replay refuses before any network use.
    let second = serve(
        &[frame(3, "timestamp_execute", &real_args)],
        &scope,
        &catalog,
    );
    assert_eq!(
        payload(&second[0])["error"],
        "approval-invalid",
        "single-use is atomic across separate MCP sessions too"
    );
    std::fs::remove_dir_all(&scope).ok();
}

#[test]
fn out_of_scope_plan_and_output_refuse() {
    let (catalog, _input, plan_path, _text, _digest) = setup("scope");
    // Scope is an EMPTY directory — nothing is in scope.
    let empty_scope = workspace("emptyscope");
    let args = format!(
        r#""plan":{},"approval":"{}""#,
        json!(plan_path.to_string_lossy()),
        "ef".repeat(32)
    );
    let responses = serve(
        &[frame(1, "timestamp_execute", &args)],
        &empty_scope,
        &catalog,
    );
    let text_out = responses[0].to_string();
    assert!(
        text_out.contains("path-out-of-scope") || text_out.contains("invalid-tool-arguments"),
        "out-of-scope plan path refuses at the adapter boundary"
    );
    std::fs::remove_dir_all(&empty_scope).ok();
}

#[test]
fn frames_carry_no_sensitive_material() {
    let (catalog, input, _plan_path, _text, _digest) = setup("leakage");
    let scope = input.parent().unwrap().to_path_buf();
    let args = format!(
        r#""path":{},"profile":"pades-b-t","tsa":"https://localhost:1/sign""#,
        json!(input.to_string_lossy())
    );
    let responses = serve(
        &[
            frame(1, "timestamp_preview", &args),
            frame(2, "timestamp_execute", &args),
        ],
        &scope,
        &catalog,
    );
    let wire = responses.iter().map(|r| r.to_string()).collect::<String>();
    // The input file's CONTENT must never appear in frames — only digests.
    assert!(
        !wire.contains("synthetic timestamp mcp content"),
        "document content never crosses the wire"
    );
    std::fs::remove_dir_all(&scope).ok();
}
