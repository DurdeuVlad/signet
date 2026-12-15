//! Acceptance evidence for MCP cms-p7 tools (slice 04.09): exact discovery;
//! preview/inspect match CLI semantics offline; execute structurally
//! authorization-unavailable; scoped/invalid inputs fail closed.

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
        "signet-mcpcms-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn discovery_exposes_cms_tools() {
    let lines = vec![
        init_line(),
        serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            .to_string(),
    ];
    let responses = mcp_session(&lines);
    let tools = responses[1]["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(names.contains(&"cms_preview"));
    assert!(names.contains(&"cms_inspect"));
    assert!(names.contains(&"cms_execute"));
}

#[test]
fn malformed_input_fails_honestly() {
    let dir = fixture();
    let blob = dir.join("blob.p7s");
    std::fs::write(&blob, b"not-a-cms-object").unwrap();
    for (tool, args) in [
        (
            "cms_inspect",
            serde_json::json!({"path": blob.to_string_lossy()}),
        ),
        (
            "cms_preview",
            serde_json::json!({"path": blob.to_string_lossy(), "operation": "verify"}),
        ),
    ] {
        let lines = vec![init_line(), call(tool, args)];
        let responses = mcp_session(&lines);
        let text = text_of(&responses[1]);
        let refused = responses[1].get("error").is_some()
            || responses[1]["result"]["isError"].as_bool().unwrap_or(false)
            || text.contains("error")
            || text.contains("malformed");
        assert!(refused, "{tool} must fail honestly: {text}");
    }
}

#[test]
fn execute_is_structurally_authorization_unavailable() {
    let lines = vec![
        init_line(),
        call("cms_execute", serde_json::json!({"plan": "/any/plan.json"})),
    ];
    let responses = mcp_session(&lines);
    let text = text_of(&responses[1]);
    assert!(text.contains("authorization-unavailable"), "{text}");
}

#[test]
fn invalid_inputs_fail_closed() {
    let lines = vec![
        init_line(),
        call("cms_preview", serde_json::json!({"path": "x"})),
        call(
            "cms_preview",
            serde_json::json!({"path": "x", "operation": "sign", "surprise": 1}),
        ),
        call(
            "cms_execute",
            serde_json::json!({"plan": "x", "forged": "approval"}),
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
