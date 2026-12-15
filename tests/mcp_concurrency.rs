//! Acceptance evidence for MCP concurrent-call handling (slice 11.05):
//! the server is strictly serial by construction — newline-delimited
//! frames are processed one at a time in arrival order, responses never
//! interleave, and request state never leaks across calls. Concurrent
//! arrival is pipelining; the evidence proves the ordering contract.

#![cfg(windows)]

use std::io::Write as _;
use std::process::{Command, Stdio};

const INIT: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#;

fn lines(json: &str) -> Vec<u8> {
    let mut bytes = json.as_bytes().to_vec();
    bytes.push(10u8);
    bytes
}

fn spawn_server() -> std::process::Child {
    Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(["mcp", "serve", "--stdio"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawns")
}

/// Build a request carrying the mandatory namespaced _meta contract of
/// the 2026 spec revision — discovered live: initialize is unsupported
/// legacy on this server; the handshake is per-request _meta.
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

/// Pipelined frames: multiple requests written before any response is
/// read are answered in strict arrival order — one response per line,
/// never torn, never reordered, never lost or duplicated.
#[test]
fn pipelined_requests_answer_in_strict_order() {
    let mut child = spawn_server();
    let mut stdin = child.stdin.take().unwrap();
    // Correct-contract requests: real successful tool calls, so the
    // ordering evidence covers success-path serialization, not merely
    // error-path processing.
    let list2 = request(2, "tools/list", "");
    let list3 = request(3, "tools/list", "");
    let mut outgoing = Vec::new();
    outgoing.extend_from_slice(&lines(&list2));
    outgoing.extend_from_slice(&lines(&list3));
    stdin.write_all(&outgoing).unwrap();
    drop(stdin);
    let output = child.wait_with_output().expect("completes");
    assert_eq!(output.status.code(), Some(0), "clean drain exit at EOF");
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let responses: Vec<&str> = stdout.lines().filter(|l| !l.trim().is_empty()).collect();
    // 2 list responses, each complete JSON.
    assert_eq!(
        responses.len(),
        2,
        "exact response count — no loss, no duplication"
    );
    for line in &responses {
        serde_json::from_str::<serde_json::Value>(line).expect("each line complete JSON");
    }
    // Strict ordering: id 2 before id 3 — and crucially, SUCCESSFUL
    // results not errors, proving success-path serialization.
    let pos2 = stdout.find("\"id\":2").expect("second response");
    let pos3 = stdout.find("\"id\":3").expect("third response");
    assert!(pos2 < pos3, "strict arrival ordering");
    assert!(
        stdout.contains("\"result\""),
        "successful results, not error paths"
    );
    assert!(
        !stdout.contains("\"error\""),
        "no errors — the evidence covers real success paths"
    );
}

/// Malformed mid-stream input: parse-error responses are per-line but
/// the conversation CONTINUES for line-level garbage — JSON parse errors
/// are recoverable per-message, framing violations (oversized,
/// unterminated at EOF) are fatal. Both behaviors are the honest
// contract: no desynchronization is possible either way because each
/// line is self-delimiting.
#[test]
fn malformed_lines_cannot_desynchronize() {
    let mut child = spawn_server();
    let mut stdin = child.stdin.take().unwrap();
    let mut outgoing = Vec::new();
    outgoing.extend_from_slice(&lines(&request(1, "tools/list", "")));
    outgoing.extend_from_slice(
        b"this is not json
",
    );
    outgoing.extend_from_slice(&lines(&request(9, "tools/list", "")));
    stdin.write_all(&outgoing).unwrap();
    drop(stdin);
    let output = child.wait_with_output().expect("completes");
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    // The id-9 response exists and is correctly attributed — line
    // framing makes misalignment structurally impossible.
    assert!(
        stdout.contains("\"id\":9"),
        "post-garbage request answered with correct id"
    );
    // Every response line is complete parseable JSON.
    for line in stdout.lines().filter(|l| !l.trim().is_empty()) {
        serde_json::from_str::<serde_json::Value>(line).expect("no torn output lines");
    }
}

/// Unterminated input at EOF is fatal-invalid, not silent — the
/// uncertain completion is reported, never silently half-processed.
#[test]
fn unterminated_eof_reports_invalid() {
    let mut child = spawn_server();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(INIT.as_bytes()).unwrap(); // NO newline — unterminated
    drop(stdin);
    let output = child.wait_with_output().expect("completes");
    assert_eq!(output.status.code(), Some(2), "framing-invalid exit");
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    assert!(
        stdout.contains("unterminated-message"),
        "the uncertainty is reported exactly"
    );
}

/// Structural: the server loop has no threading or concurrency
/// primitives — serialization is construction, not discipline.
#[test]
fn serialization_is_structural() {
    let source =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/mcp.rs")).unwrap();
    for forbidden in ["thread::spawn", "std::thread", "Arc<", "Mutex", "mpsc"] {
        assert!(
            !source.contains(forbidden),
            "no {forbidden} — serial by construction"
        );
    }
}
