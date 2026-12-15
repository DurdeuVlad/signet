//! Acceptance evidence for real MCP host operation (slice 11.05b):
//! the reference SDK handshake negotiates, and the strict 2026-native
//! contract is preserved unchanged — both modes proven live.

#![cfg(windows)]

use std::io::Write as _;
use std::process::{Command, Stdio};

fn server() -> std::process::Child {
    Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(["mcp", "serve", "--stdio"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawns")
}

fn line(json: &str) -> Vec<u8> {
    let mut bytes = json.as_bytes().to_vec();
    bytes.push(10u8);
    bytes
}

fn exchange(frames: &[&str]) -> String {
    let mut child = server();
    let mut stdin = child.stdin.take().unwrap();
    let mut outgoing = Vec::new();
    for frame in frames {
        outgoing.extend_from_slice(&line(frame));
    }
    stdin.write_all(&outgoing).unwrap();
    drop(stdin);
    let output = child.wait_with_output().expect("completes");
    String::from_utf8_lossy(&output.stdout).to_string()
}

const LEGACY_INIT: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"sdk","version":"1"}}}"#;

/// Legacy handshake negotiates with real capabilities — the exact
/// shape the reference SDK requires — and subsequent meta-free calls
/// dispatch correctly.
#[test]
fn legacy_handshake_negotiates_and_dispatches() {
    let stdout = exchange(&[
        LEGACY_INIT,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
    ]);
    assert!(
        stdout.contains("\"protocolVersion\":\"2025-11-25\""),
        "version negotiated"
    );
    assert!(stdout.contains("\"serverInfo\""), "real server info");
    assert!(
        stdout.contains("pdf_verify_inspect"),
        "tools dispatch post-negotiation"
    );
    assert!(
        !stdout.contains("legacy-initialize-unsupported"),
        "no rejection"
    );
}

/// The strict 2026-native contract is unchanged: meta-free requests
/// WITHOUT legacy negotiation still reject exactly.
#[test]
fn strict_native_contract_preserved() {
    let stdout = exchange(&[r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#]);
    assert!(
        stdout.contains("missing-or-invalid"),
        "strict meta still enforced for native mode"
    );
}

/// Legacy validation does not relax the call layer: out-of-scope or
/// malformed tool arguments still reject identically in both modes.
#[test]
fn legacy_mode_never_relaxes_call_layer() {
    let stdout = exchange(&[
        LEGACY_INIT,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"pdf_verify_inspect","arguments":{"path":"x","unexpected":"y"}}}"#,
    ]);
    assert!(
        stdout.contains("unexpected-argument"),
        "argument strictness identical in legacy mode"
    );
}
