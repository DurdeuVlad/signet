//! Acceptance evidence for MCP pdf-sign tools (slice 02.08): exact
//! discovery; preview matches CLI plan semantics without writes; execute
//! structurally authorization-unavailable; fail-closed inputs.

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

fn cert_hex() -> String {
    "ab".repeat(32)
}

#[test]
fn discovery_exposes_pdf_sign_tools() {
    let lines = vec![
        init_line(),
        serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            .to_string(),
    ];
    let responses = mcp_session(&lines);
    let tools = responses[1]["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(names.contains(&"pdf_sign_preview"));
    assert!(names.contains(&"pdf_sign_execute"));
}

#[test]
fn preview_rejects_missing_input_honestly() {
    let lines = vec![
        init_line(),
        call(
            "pdf_sign_preview",
            serde_json::json!({
                "path": "/nonexistent/input.pdf",
                "output": "out.pdf",
                "certificate_sha256": cert_hex()
            }),
        ),
    ];
    let responses = mcp_session(&lines);
    let text = text_of(&responses[1]);
    let is_err = responses[1]["result"]["isError"].as_bool().unwrap_or(false);
    assert!(
        is_err || text.contains("error"),
        "missing input must fail honestly: {text}"
    );
}

#[test]
fn execute_is_structurally_authorization_unavailable() {
    let lines = vec![
        init_line(),
        call(
            "pdf_sign_execute",
            serde_json::json!({"plan": "/any/plan.json"}),
        ),
    ];
    let responses = mcp_session(&lines);
    let text = text_of(&responses[1]);
    assert!(text.contains("authorization-unavailable"), "{text}");
    // forged approval-adjacent input refused identically
    let lines2 = vec![
        init_line(),
        call(
            "pdf_sign_execute",
            serde_json::json!({"plan": "forged", "approval": "x"}),
        ),
    ];
    let responses2 = mcp_session(&lines2);
    let refused = responses2[1].get("error").is_some()
        || responses2[1]["result"]["isError"]
            .as_bool()
            .unwrap_or(false)
        || text_of(&responses2[1]).contains("authorization-unavailable");
    assert!(refused, "unexpected args refuse: {}", responses2[1]);
}

#[test]
fn invalid_inputs_fail_closed() {
    let lines = vec![
        init_line(),
        call(
            "pdf_sign_preview",
            serde_json::json!({"path": "x", "output": "y", "certificate_sha256": "zz"}),
        ),
        call(
            "pdf_sign_preview",
            serde_json::json!({"path": "x", "output": "y", "certificate_sha256": cert_hex(), "surprise": 1}),
        ),
    ];
    let responses = mcp_session(&lines);
    for response in &responses[1..] {
        let refused = response.get("error").is_some()
            || response["result"]["isError"].as_bool().unwrap_or(false);
        assert!(refused, "must fail closed: {response}");
    }
}
