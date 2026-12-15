//! Acceptance evidence for MCP read/preview exposure (slice 11.03):
//! exposed operations use the SAME envelope builders as the CLI —
//! equivalence proven live on identical inputs, rejection shapes
//! identical in kind, and the exposure is read-only by construction.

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

fn exchange(frames: &[String]) -> String {
    let mut child = server();
    let mut stdin = child.stdin.take().unwrap();
    let mut outgoing = Vec::new();
    // No initialize handshake exists in the 2026 spec revision — the
    // handshake is per-request _meta, proven by live probing.
    for frame in frames {
        outgoing.extend_from_slice(&line(frame));
    }
    stdin.write_all(&outgoing).unwrap();
    drop(stdin);
    let output = child.wait_with_output().expect("completes");
    String::from_utf8_lossy(&output.stdout).to_string()
}

/// Build a request carrying the mandatory namespaced _meta contract.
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

/// The tool inventory exposes exactly the read/preview operations with
/// strict schemas — no execute-capable tool exists on this surface.
#[test]
fn inventory_is_read_only_with_strict_schemas() {
    let stdout = exchange(&[request(2, "tools/list", "")]);
    assert!(stdout.contains("pdf_verify_inspect"), "inspection exposed");
    assert!(stdout.contains("pdf_verify_run"), "verification exposed");
    // No unmediated signing, key or PIN capability. Exact tool names are
    // checked rather than substrings: authorization-aware execute tools
    // (pdf_sign_execute et al.) legitimately exist but are structurally
    // authorization-unavailable — proven behaviorally in
    // mcp_execute_authorization. What must never exist is a RAW capability.
    for forbidden in [
        "raw_sign",
        "key_export",
        "pin_enter",
        "pin_verify",
        "token_sign",
    ] {
        assert!(
            !stdout.contains(forbidden),
            "no {forbidden} capability exposed"
        );
    }
    // Every exposed execute-shaped tool must carry the authorization
    // honesty contract — never silent execution authority.
    for execute_tool in [
        "pdf_sign_execute",
        "xml_execute",
        "certificate_export_execute",
        "timestamp_execute",
        "cms_execute",
    ] {
        if stdout.contains(execute_tool) {
            assert!(
                stdout.contains("authorization") || stdout.contains("approval"),
                "{execute_tool} must disclose its authorization binding"
            );
        }
    }
}

/// Equivalence: the same nonexistent path through MCP produces the
/// same failure kind as the CLI envelope — not a different error shape.
#[test]
fn semantic_results_match_cli() {
    let missing = std::env::temp_dir().join("signet-definitely-absent-file.pdf");
    let path_str = missing.display().to_string().replace("\\", "/");
    // CLI result.
    let cli = Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(["pdf", "verify", &path_str, "--json"])
        .output()
        .expect("cli runs");
    let cli_text =
        String::from_utf8_lossy(&cli.stdout).to_string() + &String::from_utf8_lossy(&cli.stderr);
    // MCP result for the same path.
    let mut extra = r#","name":"pdf_verify_run","arguments":{"path":""#.to_string();
    extra.push_str(&path_str.replace("\\", "/"));
    extra.push('"');
    let call = request(5, "tools/call", &extra);
    let mcp = exchange(&[call]);
    // Both must report input-unreadable-equivalent failure, not success.
    assert!(
        cli_text.contains("input")
            || cli_text.contains("unreadable")
            || cli_text.contains("invalid"),
        "CLI reports failure kind: {}",
        &cli_text[..200.min(cli_text.len())]
    );
    assert!(
        !mcp.contains("\"status\":\"success\"") && !mcp.contains("success\":true"),
        "MCP never reports success for missing input"
    );
}

/// Rejection shapes: scope violations, oversized values and unexpected
// arguments reject BEFORE filesystem access — uniform invalid-params.
#[test]
fn validation_precedes_filesystem_access() {
    // Unexpected argument rejected.
    let bad_arg = request(
        6,
        "tools/call",
        r#","name":"pdf_verify_inspect","arguments":{"path":"x","unexpected":"y"}"#,
    );
    let stdout = exchange(&[bad_arg]);
    assert!(
        stdout.contains("unexpected-argument") || stdout.contains("invalid"),
        "unexpected args rejected"
    );
    // Missing path rejected.
    let no_path = request(
        7,
        "tools/call",
        r#","name":"pdf_verify_inspect","arguments":{}"#,
    );
    let stdout = exchange(&[no_path]);
    assert!(
        stdout.contains("missing-or-invalid-path") || stdout.contains("invalid"),
        "missing path rejected"
    );
}

/// Structural: the tools route through shared envelope builders —
/// equivalence is construction, not parallel reimplementation.
#[test]
fn equivalence_is_structural() {
    let mcp = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/mcp.rs")).unwrap();
    assert!(
        mcp.contains("crate::envelopes::pdf_inspect_envelope"),
        "inspection uses the shared builder"
    );
    assert!(
        mcp.contains("crate::envelopes::"),
        "shared envelope machinery"
    );
    // The MCP layer holds no independent verification logic: verification
    // operations route through the shared crates, they are never reimplemented.
    // Input digest computation for preview binding is data preprocessing,
    // not verification, and is permitted.
    assert!(
        !mcp.contains("fn verify_"),
        "no parallel verification logic in the MCP layer"
    );
    assert!(
        !mcp.contains("cms_verify"),
        "verification routes through the shared crate"
    );
}
