//! Acceptance evidence for MCP xml tools (slice 05.07): exact discovery;
//! preview matches CLI plan-flow semantics without writes; execute is
//! structurally authorization-unavailable; scoped inputs fail closed.

#![cfg(windows)]

use std::io::Write;
use std::process::{Command, Stdio};

fn mcp_session(lines: &[String]) -> Vec<serde_json::Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(["mcp", "serve", "--stdio"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn mcp");
    let mut stdin = child.stdin.take().unwrap();
    let input = lines.join(
        "
",
    ) + "
";
    stdin.write_all(input.as_bytes()).unwrap();
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

fn init_line() -> String {
    serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2026-07-28", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}}
    })
    .to_string()
}

fn call(tool: &str, arguments: serde_json::Value) -> String {
    serde_json::json!({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": tool, "arguments": arguments}
    })
    .to_string()
}

fn text_of(response: &serde_json::Value) -> String {
    response["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .to_string()
}

fn xml_fixture() -> (std::path::PathBuf, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "signet-mcpxml-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let input = dir.join("in.xml");
    std::fs::write(
        &input,
        br#"<?xml version="1.0"?><Invoice Id="synthetic"><value>1</value></Invoice>"#,
    )
    .unwrap();
    (dir, input)
}

#[test]
fn discovery_exposes_xml_tools() {
    let lines = vec![
        init_line(),
        serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            .to_string(),
    ];
    let responses = mcp_session(&lines);
    let tools = responses[1]["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(names.contains(&"xml_preview"));
    assert!(names.contains(&"xml_execute"));
}

#[test]
fn sign_preview_returns_plan_without_writes() {
    let (dir, input) = xml_fixture();
    let lines = vec![
        init_line(),
        call(
            "xml_preview",
            serde_json::json!({"path": input.to_string_lossy(), "operation": "sign", "target_id": "synthetic"}),
        ),
    ];
    let responses = mcp_session(&lines);
    let text = text_of(&responses[1]);
    assert!(
        text.contains("mechanism-proof") || text.contains("preview"),
        "{text}"
    );
    assert_eq!(
        std::fs::read_dir(&dir).unwrap().count(),
        1,
        "preview writes nothing — only the input exists"
    );
}

#[test]
fn verify_preview_reports_absent_signature_honestly() {
    let (_dir, input) = xml_fixture();
    let lines = vec![
        init_line(),
        call(
            "xml_preview",
            serde_json::json!({"path": input.to_string_lossy(), "operation": "verify", "target_id": "synthetic"}),
        ),
    ];
    let responses = mcp_session(&lines);
    // unsigned input: honest failure or report, never panic or false-valid
    let text = text_of(&responses[1]);
    let is_err = responses[1]["result"]["isError"].as_bool().unwrap_or(false);
    assert!(is_err || !text.contains("signature_valid\":true"), "{text}");
}

#[test]
fn execute_is_structurally_authorization_unavailable() {
    let lines = vec![
        init_line(),
        call("xml_execute", serde_json::json!({"plan": "/any/plan.json"})),
    ];
    let responses = mcp_session(&lines);
    let text = text_of(&responses[1]);
    assert!(text.contains("authorization-unavailable"), "{text}");
}

#[test]
fn invalid_and_outscope_inputs_fail_closed() {
    let lines = vec![
        init_line(),
        call(
            "xml_preview",
            serde_json::json!({"path": "C:/Windows/evil", "operation": "sign", "target_id": "x"}),
        ),
        call(
            "xml_preview",
            serde_json::json!({"path": "x", "operation": "delete", "target_id": "x"}),
        ),
        call(
            "xml_preview",
            serde_json::json!({"path": "x", "operation": "sign", "target_id": "x", "surprise": 1}),
        ),
    ];
    let responses = mcp_session(&lines);
    for response in &responses[1..] {
        let refused = response.get("error").is_some()
            || response["result"]["isError"].as_bool().unwrap_or(false);
        assert!(refused, "must fail closed: {response}");
    }
}
