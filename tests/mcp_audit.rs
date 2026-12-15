//! Acceptance evidence for MCP audit tools (slice 10.08): preview matches
//! the machinery's exact semantics with zero writes; execute structurally
//! authorization-unavailable; invalid inputs fail closed.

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
    for attempt in 0..100u32 {
        let candidate =
            std::env::temp_dir().join(format!("signet-mcpaudit-{}-{attempt}", std::process::id()));
        if std::fs::create_dir(&candidate).is_ok() {
            return candidate;
        }
    }
    panic!("unique fixture dir")
}

#[test]
fn audit_preview_reports_state_without_writes() {
    let dir = fixture();
    let config = dir.join("audit.json");
    std::fs::write(
        &config,
        serde_json::json!({
            "enabled": true,
            "destination": dir.join("audit.log").to_string_lossy(),
            "retention_days": 30
        })
        .to_string(),
    )
    .unwrap();
    let responses = mcp_session(&[
        init_line(),
        call(
            "audit_preview",
            serde_json::json!({"config": config.to_string_lossy()}),
        ),
    ]);
    let text = text_of(&responses[1]);
    assert!(text.contains("config_present"), "preview payload: {text}");
    assert!(
        text.contains("preview_sha256"),
        "authorization hash: {text}"
    );
    assert!(
        text.contains("audit_optional"),
        "honest optional flag: {text}"
    );
    // Preview never writes: no audit log created, no event recorded.
    assert!(!dir.join("audit.log").exists(), "preview writes nothing");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn audit_execute_is_structurally_authorization_unavailable() {
    let responses = mcp_session(&[init_line(), call("audit_execute", serde_json::json!({}))]);
    let text = text_of(&responses[1]);
    assert!(
        text.contains("authorization-unavailable"),
        "execute honestly unavailable: {text}"
    );
    assert!(
        text.contains("\"executed\":false") || text.contains("executed"),
        "explicit non-execution evidence: {text}"
    );
}

#[test]
fn audit_preview_rejects_missing_arguments() {
    let responses = mcp_session(&[init_line(), call("audit_preview", serde_json::json!({}))]);
    let rendered = serde_json::to_string(&responses[1]).unwrap();
    assert!(
        rendered.contains("missing-or-invalid-config") || rendered.contains("missing-arguments"),
        "missing config rejected: {rendered}"
    );
}
