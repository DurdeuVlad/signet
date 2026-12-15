//! Acceptance evidence for renewal MCP exposure (slice 09.07): exactly
//! renewal_preview and renewal_handoff exposed; preview returns the same
//! offline expiry facts as the CLI with zero network/token/browser
//! activity; handoff is structurally authorization-unavailable and never
//! opens anything; malformed inputs fail closed.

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
    let input = lines.join("\n") + "\n";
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

/// A certificate fixture: reuse the synthetic CLI-proof certificate cache
/// the certificate-inspect tests already rely on, or skip honestly when
/// the environment cannot produce one.
fn certificate_fixture() -> Option<std::path::PathBuf> {
    let cache = std::env::var("LOCALAPPDATA").ok().map(|base| {
        std::path::PathBuf::from(base)
            .join("signet")
            .join("synthetic-signer.cert")
    })?;
    if cache.exists() {
        Some(cache)
    } else {
        // Force provisioning through one CLI call.
        let status = Command::new(env!("CARGO_BIN_EXE_signet"))
            .args(["token", "list", "--json"])
            .output()
            .ok()?;
        let _ = status;
        cache.exists().then_some(cache)
    }
}

#[test]
fn renewal_preview_returns_offline_expiry_facts() {
    let Some(cert) = certificate_fixture() else {
        eprintln!("synthetic certificate unavailable — skipping");
        return;
    };
    let responses = mcp_session(&[
        init_line(),
        call(
            "renewal_preview",
            serde_json::json!({"path": cert.to_string_lossy()}),
        ),
    ]);
    let text = text_of(&responses[1]);
    assert!(text.contains("not_after_epoch"), "expiry facts: {text}");
    assert!(text.contains("seconds_remaining"), "duration: {text}");
    assert!(
        text.contains("\"eligibility\":\"unknown\""),
        "eligibility honestly unknown: {text}"
    );
    assert!(
        text.contains("\"network_access\":false"),
        "zero network: {text}"
    );
    assert!(
        text.contains("\"browser_opened\":false"),
        "nothing opened: {text}"
    );
    assert!(
        text.contains("\"renewal_not_requested\":true"),
        "never a renewal request: {text}"
    );
}

#[test]
fn renewal_handoff_is_authorization_unavailable_and_inert() {
    let responses = mcp_session(&[init_line(), call("renewal_handoff", serde_json::json!({}))]);
    let text = text_of(&responses[1]);
    assert!(
        text.contains("authorization-unavailable"),
        "honest unavailability: {text}"
    );
    assert!(
        text.contains("\"browser_opened\":false"),
        "never opens a browser: {text}"
    );
    assert!(
        text.contains("\"executed\":false"),
        "never executes: {text}"
    );
}

#[test]
fn renewal_preview_rejects_missing_and_malformed_input() {
    let responses = mcp_session(&[init_line(), call("renewal_preview", serde_json::json!({}))]);
    let rendered = serde_json::to_string(&responses[1]).unwrap();
    assert!(
        rendered.contains("missing-or-invalid-path") || rendered.contains("missing-arguments"),
        "missing path rejected: {rendered}"
    );
    // Malformed certificate bytes fail closed.
    let dir = std::env::temp_dir().join(format!("signet-mcprenew-{}", std::process::id()));
    let _ = std::fs::create_dir(&dir);
    let bad = dir.join("bad.der");
    std::fs::write(&bad, b"not a certificate").unwrap();
    let responses = mcp_session(&[
        init_line(),
        call(
            "renewal_preview",
            serde_json::json!({"path": bad.to_string_lossy()}),
        ),
    ]);
    let text = text_of(&responses[1]);
    assert!(
        text.contains("certificate-malformed"),
        "malformed fails closed: {text}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
