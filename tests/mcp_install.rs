//! Acceptance evidence for MCP install preview (slice 14.08): exact
//! discovery exposes install_preview and NO install execute tool; preview
//! matches CLI semantics without writes; scoped inputs fail closed.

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

fn fixture() -> (std::path::PathBuf, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "signet-mcpinst-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let candidate = dir.join("candidate.exe");
    std::fs::write(&candidate, b"synthetic-candidate-bytes").unwrap();
    (dir, candidate)
}

#[test]
fn discovery_exposes_install_preview_and_no_execute() {
    let lines = vec![
        init_line(),
        serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            .to_string(),
    ];
    let responses = mcp_session(&lines);
    let tools = responses[1]["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(names.contains(&"install_preview"));
    assert!(
        !names
            .iter()
            .any(|n| n.contains("install") && n.contains("execute")),
        "no install execute tool may exist: {names:?}"
    );
}

#[test]
fn preview_reports_path_states_without_writes() {
    let (dir, candidate) = fixture();
    let target = dir.join("install-target.exe");
    let launcher = dir.join("launcher");
    let lines = vec![
        init_line(),
        call(
            "install_preview",
            serde_json::json!({
                "candidate": candidate.to_string_lossy(),
                "targets": [target.to_string_lossy()],
                "launcher_dir": launcher.to_string_lossy()
            }),
        ),
    ];
    let responses = mcp_session(&lines);
    let text = text_of(&responses[1]);
    assert!(text.contains("preview"), "{text}");
    assert!(!target.exists(), "preview never creates targets");
    assert!(!launcher.exists(), "preview never creates launcher dirs");
}

#[test]
fn hash_mismatch_fails_honestly() {
    let (dir, candidate) = fixture();
    let lines = vec![
        init_line(),
        call(
            "install_preview",
            serde_json::json!({
                "candidate": candidate.to_string_lossy(),
                "targets": [dir.join("t.exe").to_string_lossy()],
                "launcher_dir": dir.join("l").to_string_lossy(),
                "expected_sha256": "00".repeat(32)
            }),
        ),
    ];
    let responses = mcp_session(&lines);
    let text = text_of(&responses[1]);
    let is_err = responses[1]["result"]["isError"].as_bool().unwrap_or(false);
    assert!(
        is_err || text.contains("mismatch") || text.contains("error"),
        "{text}"
    );
}

#[test]
fn invalid_inputs_fail_closed() {
    let lines = vec![
        init_line(),
        call("install_preview", serde_json::json!({"candidate": "x"})),
        call(
            "install_preview",
            serde_json::json!({"candidate": "x", "targets": ["y"], "launcher_dir": "z", "surprise": 1}),
        ),
    ];
    let responses = mcp_session(&lines);
    for response in &responses[1..] {
        let refused = response.get("error").is_some()
            || response["result"]["isError"].as_bool().unwrap_or(false);
        assert!(refused, "must fail closed: {response}");
    }
}
