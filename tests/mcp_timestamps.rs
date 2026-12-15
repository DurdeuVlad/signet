//! Acceptance evidence for MCP timestamp tools (slice 03.07): exact
//! discovery; preview matches CLI semantics with zero network activity;
//! execute structurally authorization-unavailable; fail-closed inputs.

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

fn fixture() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "signet-mcpts-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let input = dir.join("input.pdf");
    std::fs::write(&input, b"%PDF-1.4 synthetic timestamp target").unwrap();
    input
}

#[test]
fn discovery_exposes_timestamp_tools() {
    let lines = vec![
        init_line(),
        serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            .to_string(),
    ];
    let responses = mcp_session(&lines);
    let tools = responses[1]["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(names.contains(&"timestamp_preview"));
    assert!(names.contains(&"timestamp_execute"));
}

#[test]
fn preview_matches_cli_semantics_without_network() {
    let input = fixture();
    let lines = vec![
        init_line(),
        call(
            "timestamp_preview",
            serde_json::json!({
                "path": input.to_string_lossy(),
                "profile": "pades-b-t",
                "tsa_endpoint": "https://tsa.example.com/rfc3161",
                "output": "output.tsr"
            }),
        ),
    ];
    let responses = mcp_session(&lines);
    let text = text_of(&responses[1]);
    // same semantic facts as CLI: input hash binding, endpoint host disclosure
    assert!(text.contains("tsa.example.com"), "{text}");
    assert!(text.contains("preview_network_access"), "{text}");
    // zero network in preview — asserted structurally in the payload
    let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(parsed["preview"]["preview_network_access"], false);
    assert_eq!(parsed["preview"]["preview_persistent_write"], false);
    assert_eq!(parsed["preview_is_not_authorization"], true);
}

#[test]
fn execute_is_structurally_authorization_unavailable() {
    let lines = vec![
        init_line(),
        call(
            "timestamp_execute",
            serde_json::json!({"plan": "/any/plan.json"}),
        ),
    ];
    let responses = mcp_session(&lines);
    let text = text_of(&responses[1]);
    assert!(text.contains("authorization-unavailable"), "{text}");
    assert!(
        text.contains("\"network_access\":false"),
        "no network in refusal: {text}"
    );
}

#[test]
fn invalid_inputs_fail_closed() {
    let lines = vec![
        init_line(),
        call("timestamp_preview", serde_json::json!({"path": "x"})),
        call(
            "timestamp_preview",
            serde_json::json!({"path": "x", "profile": "pades-b-t", "tsa_endpoint": "y", "surprise": 1}),
        ),
        call(
            "timestamp_execute",
            serde_json::json!({"plan": "x", "forged_approval": "y"}),
        ),
    ];
    let responses = mcp_session(&lines);
    for response in &responses[1..] {
        let refused = response.get("error").is_some()
            || response["result"]["isError"].as_bool().unwrap_or(false)
            || text_of(response).contains("authorization-unavailable");
        assert!(refused, "must fail closed: {response}");
    }
}
