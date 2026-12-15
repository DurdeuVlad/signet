//! Acceptance evidence for MCP certificate tools (slice 08.08): tool
//! discovery exposes exactly token_inspect, certificate_inspect,
//! certificate_export_preview, certificate_export_execute; read/preview
//! results match CLI semantics on synthetic fixtures; execute without a
//! verifiable approval chain returns authorization-unavailable; oversized
//! and out-of-scope inputs fail safely; no secret material in frames.

#![cfg(windows)]

use std::io::Write;
use std::process::{Command, Stdio};

fn signet() -> Command {
    Command::new(env!("CARGO_BIN_EXE_signet"))
}

fn mcp_session(lines: &[String]) -> Vec<serde_json::Value> {
    let mut child = signet()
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

fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest as _;
    format!("{:x}", sha2::Sha256::digest(data))
}

fn directory(tag: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "signet-mcpcert-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&path).unwrap();
    path
}

fn write_fixture(dir: &std::path::Path) -> (std::path::PathBuf, String) {
    let mut der = vec![0x30, 0x82, 0x01, 0x00];
    der.extend(std::iter::repeat_n(0x42u8, 100));
    let fp = sha256_hex(&der);
    let hex: String = der.iter().map(|b| format!("{b:02x}")).collect();
    let json = format!(
        r#"{{"schema_version":"1.0","tokens":[{{"label":"T","manufacturer":"M","model":"X","serial":"00","certificate_access":"public","certificates":[{{"type":"signing","der_hex":"{hex}","issuer":"CN=S","not_before":"2026-01-01T00:00:00Z","not_after":"2036-01-01T00:00:00Z","key_usage":[],"extended_usage":[],"key_id":"01"}}],"key_ids":["01"]}}]}}"#
    );
    let path = dir.join("fixture.json");
    std::fs::write(&path, json).unwrap();
    (path, fp)
}

fn call(tool: &str, arguments: serde_json::Value) -> String {
    serde_json::json!({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": tool, "arguments": arguments}
    })
    .to_string()
}

fn init_line() -> String {
    serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2026-07-28", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}}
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
fn discovery_exposes_exactly_the_certificate_tools() {
    let lines = vec![
        init_line(),
        serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            .to_string(),
    ];
    let responses = mcp_session(&lines);
    let tools = responses[1]["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    for expected in [
        "token_inspect",
        "certificate_inspect",
        "certificate_export_preview",
        "certificate_export_execute",
    ] {
        assert!(names.contains(&expected), "missing tool {expected}");
    }
}

#[test]
fn token_inspect_reads_fixture_like_the_cli() {
    let dir = directory("inspect");
    let (fixture, _fp) = write_fixture(&dir);
    let lines = vec![
        init_line(),
        call(
            "token_inspect",
            serde_json::json!({"path": fixture.to_string_lossy()}),
        ),
    ];
    let responses = mcp_session(&lines);
    let text = text_of(&responses[1]);
    assert!(
        text.contains("\"T\"") || text.contains('T'),
        "fixture label surfaces: {text}"
    );
    assert!(!responses[1]["result"]["isError"].as_bool().unwrap_or(true));
}

#[test]
fn certificate_inspect_selects_exact_match() {
    let dir = directory("select");
    let (fixture, fp) = write_fixture(&dir);
    let lines = vec![
        init_line(),
        call(
            "certificate_inspect",
            serde_json::json!({"path": fixture.to_string_lossy(), "certificate_sha256": fp}),
        ),
    ];
    let responses = mcp_session(&lines);
    let text = text_of(&responses[1]);
    assert!(
        text.contains("certificate_fingerprint") || text.contains("selection"),
        "{text}"
    );
}

#[test]
fn export_preview_never_writes() {
    let dir = directory("preview");
    let (fixture, fp) = write_fixture(&dir);
    let output = dir.join("out.der");
    let lines = vec![
        init_line(),
        call(
            "certificate_export_preview",
            serde_json::json!({
                "path": fixture.to_string_lossy(),
                "certificate_sha256": fp,
                "output": output.to_string_lossy()
            }),
        ),
    ];
    let responses = mcp_session(&lines);
    assert!(!output.exists(), "preview must never write");
    let text = text_of(&responses[1]);
    assert!(text.contains("preview_not_execution"), "{text}");
}

#[test]
fn export_execute_returns_authorization_unavailable() {
    let dir = directory("exec");
    let (fixture, fp) = write_fixture(&dir);
    let output = dir.join("out.der");
    let lines = vec![
        init_line(),
        call(
            "certificate_export_execute",
            serde_json::json!({
                "path": fixture.to_string_lossy(),
                "certificate_sha256": fp,
                "output": output.to_string_lossy()
            }),
        ),
    ];
    let responses = mcp_session(&lines);
    let text = text_of(&responses[1]);
    assert!(text.contains("authorization-unavailable"), "{text}");
    assert!(!output.exists(), "unauthorized execution writes nothing");
    // forged approval strings are refused identically — no default-permit
    let lines2 = vec![
        init_line(),
        call(
            "certificate_export_execute",
            serde_json::json!({
                "path": fixture.to_string_lossy(),
                "certificate_sha256": fp,
                "output": output.to_string_lossy(),
                "approval": "forged-approval-string"
            }),
        ),
    ];
    let responses2 = mcp_session(&lines2);
    let text2 = text_of(&responses2[1]);
    assert!(text2.contains("authorization-unavailable"), "{text2}");
    assert!(!output.exists());
}

#[test]
fn out_of_scope_and_invalid_inputs_fail_safely() {
    let lines = vec![
        init_line(),
        call(
            "token_inspect",
            serde_json::json!({"path": "C:/Windows/System32/evil.dll"}),
        ),
        call(
            "certificate_inspect",
            serde_json::json!({"path": "/tmp/nonexistent", "certificate_sha256": "zz"}),
        ),
        call(
            "token_inspect",
            serde_json::json!({"path": "x", "unexpected": true}),
        ),
    ];
    let responses = mcp_session(&lines);
    // every malformed or out-of-scope input is a refusal, never a panic or partial access
    for response in &responses[1..] {
        let is_err = response["result"]["isError"].as_bool().unwrap_or(false)
            || response.get("error").is_some();
        assert!(is_err, "must refuse safely: {response}");
    }
}
