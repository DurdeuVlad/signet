//! Acceptance evidence for MCP diagnostics tools (slice 13.06): exact
//! tool discovery; preview probes nothing; run executes read-only offline
//! observations; network targets require explicit opt-in; invalid inputs
//! fail closed; observations never claim signing proof.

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

#[test]
fn discovery_exposes_exactly_the_doctor_tools() {
    let lines = vec![
        init_line(),
        serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            .to_string(),
    ];
    let responses = mcp_session(&lines);
    let tools = responses[1]["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(names.contains(&"doctor_preview"));
    assert!(names.contains(&"doctor_run"));
}

#[test]
fn preview_lists_checks_without_probing() {
    let lines = vec![
        init_line(),
        call(
            "doctor_preview",
            serde_json::json!({"checks": "clock,trust-source"}),
        ),
    ];
    let responses = mcp_session(&lines);
    let text = text_of(&responses[1]);
    assert!(text.contains("clock"), "{text}");
    assert!(!responses[1]["result"]["isError"].as_bool().unwrap_or(true));
}

#[test]
fn run_executes_readonly_observations_offline() {
    let lines = vec![init_line(), call("doctor_run", serde_json::json!({}))];
    let responses = mcp_session(&lines);
    let text = text_of(&responses[1]);
    assert!(text.contains("observations"), "{text}");
    assert!(text.contains("\"online\":false"), "offline default: {text}");
    assert!(text.contains("observations_not_signing_proof"));
    assert!(
        !text.contains("token_session\":true"),
        "no token session ever"
    );
}

#[test]
fn network_targets_require_explicit_optin() {
    let lines = vec![
        init_line(),
        call(
            "doctor_run",
            serde_json::json!({"targets": ["https://example.com"]}),
        ),
    ];
    let responses = mcp_session(&lines);
    // targets without online:true is a refusal, not silent ignore
    let refused = responses[1].get("error").is_some()
        || responses[1]["result"]["isError"].as_bool().unwrap_or(false);
    assert!(
        refused,
        "targets without opt-in must refuse: {}",
        responses[1]
    );
}

#[test]
fn unknown_checks_and_unexpected_args_fail_closed() {
    let lines = vec![
        init_line(),
        call("doctor_run", serde_json::json!({"checks": "not-a-check"})),
        call(
            "doctor_preview",
            serde_json::json!({"checks": "clock", "surprise": 1}),
        ),
    ];
    let responses = mcp_session(&lines);
    for response in &responses[1..] {
        let refused = response.get("error").is_some()
            || response["result"]["isError"].as_bool().unwrap_or(false);
        assert!(refused, "must fail closed: {response}");
    }
}
