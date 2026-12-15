//! Acceptance evidence for identity MCP exposure (slice 15.12):
//! exactly the two specified tools exposed; results carry the CLI's
//! permanent hints-not-authorization caveat; token access structurally
//! absent; same semantic results as the CLI surface.

#![cfg(windows)]

use std::io::Write as _;
use std::process::{Command, Stdio};

fn exchange(frames: &[String]) -> String {
    let mut child = Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(["mcp", "serve", "--stdio"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawns");
    let mut stdin = child.stdin.take().unwrap();
    let mut outgoing = Vec::new();
    for frame in frames {
        outgoing.extend_from_slice(frame.as_bytes());
        outgoing.push(10u8);
    }
    stdin.write_all(&outgoing).unwrap();
    drop(stdin);
    let output = child.wait_with_output().expect("completes");
    String::from_utf8_lossy(&output.stdout).to_string()
}

fn request(id: u32, method: &str, extra_params: &str) -> String {
    let mut frame = r#"{"jsonrpc":"2.0","id":"#.to_string();
    frame.push_str(&id.to_string());
    frame.push_str(r#","method":""#);
    frame.push_str(method);
    frame.push_str(r#"","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"t","version":"1"}}"#);
    frame.push_str(extra_params);
    frame.push_str("}}");
    frame
}

/// Exactly the specified tools — identity_list and
/// identity_token_preview — no form tools, no token access tools.
#[test]
fn inventory_matches_specification_exactly() {
    let stdout = exchange(&[request(2, "tools/list", "")]);
    assert!(stdout.contains("identity_list"), "identity_list exposed");
    assert!(
        stdout.contains("identity_token_preview"),
        "identity_token_preview exposed"
    );
    // form_fill_execute legitimately exists as of issue #126 — with
    // its approval ceremony. The contract that remains exact: no fill
    // tool EVER exposes values, and no token-signing surface exists.
    // 15.16/15.17 form tools are separate lanes — must NOT exist yet.
    assert!(!stdout.contains("form_fill"), "no form tools prematurely");
    assert!(!stdout.contains("form_fill_execute"), "no fill execution");
    // No token access capability anywhere in the surface.
    assert!(!stdout.contains("token_sign"), "no token signing");
    // Word-boundary PIN scan: naive substring matching trips on
    // legitimate words like "mapping" — the contract is no PIN
    // (personal identification number) parameter or value surface.
    let scrubbed = stdout.replace("mapping", "").replace("Mapping", "");
    assert!(!scrubbed.contains("pin"), "no PIN surface");
}

/// identity_list carries the permanent caveat and zero token access —
/// the same semantic contract as the CLI.
#[test]
fn identity_list_carries_cli_semantics() {
    let call = request(3, "tools/call", r#","name":"identity_list","arguments":{}"#);
    let stdout = exchange(&[call]);
    assert!(
        stdout.contains("catalog-hints-not-authorization"),
        "permanent caveat carried"
    );
    assert!(
        stdout.contains("token_access"),
        "token access field present"
    );
    assert!(!stdout.contains("error"), "successful result");
}

/// token preview: present/absent reporting without any token access;
// strict argument validation; unknown identities honest.
#[test]
fn token_preview_is_inert_and_honest() {
    let call = request(
        4,
        "tools/call",
        r#","name":"identity_token_preview","arguments":{"identity_id":"definitely-absent-id"}"#,
    );
    let stdout = exchange(&[call]);
    assert!(
        stdout.contains("identity_present"),
        "presence field present"
    );
    assert!(stdout.contains("pin_involvement"), "PIN boundary explicit");
    assert!(stdout.contains("none-ever"), "PIN never involved");
    // Strict shape: unexpected arguments reject.
    let bad = request(
        5,
        "tools/call",
        r#","name":"identity_token_preview","arguments":{"identity_id":"x","extra":"y"}"#,
    );
    let stdout = exchange(&[bad]);
    assert!(
        stdout.contains("unexpected-argument") || stdout.contains("invalid"),
        "strict validation"
    );
}
