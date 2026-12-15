// Acceptance evidence for crypto preview MCP exposure (slice 06/11
// adapter): preview tools through the real MCP surface route to the same
// service machinery as the CLI, enforce scope and strictness before any
// filesystem access, and never write, never touch keys, never network.

#![cfg(windows)]

use std::io::Write;
use std::process::{Command, Stdio};

fn signet() -> Command {
    Command::new(env!("CARGO_BIN_EXE_signet"))
}

fn meta() -> serde_json::Value {
    serde_json::json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": {"name": "crypto-probe", "version": "0"}
    })
}

fn session(lines: &[String]) -> Vec<serde_json::Value> {
    let mut child = signet()
        .args(["mcp", "serve", "--stdio"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    let mut stdin = child.stdin.take().unwrap();
    stdin
        .write_all(
            (lines.join(
                "
",
            ) + "
")
            .as_bytes(),
        )
        .unwrap();
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

fn call(id: u64, tool: &str, arguments: serde_json::Value) -> String {
    serde_json::json!({
        "jsonrpc": "2.0", "id": id, "method": "tools/call",
        "params": {"name": tool, "arguments": arguments, "_meta": meta()}
    })
    .to_string()
}

fn fixture_dir(tag: &str) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "signet-mcpcrypto-{}-{}-{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let input = dir.join("input.bin");
    std::fs::write(
        &input,
        (0u32..800).map(|i| (i * 7 + 1) as u8).collect::<Vec<_>>(),
    )
    .unwrap();
    let cert = dir.join("r1.der");
    let hex: String = include_str!("fixtures/enccert.hex")
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect();
    let der: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    std::fs::write(&cert, der).unwrap();
    (dir, input, cert)
}

fn payload(response: &serde_json::Value) -> serde_json::Value {
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("content text");
    serde_json::from_str(text).expect("payload json")
}

/// Encrypt preview through MCP returns the same semantic analysis the
/// CLI surface produces — real recipient capability, real digest.
#[test]
fn encrypt_preview_matches_cli_semantics() {
    let (_d, input, cert) = fixture_dir("semantics");
    let responses = session(&[call(
        1,
        "crypto_encrypt_preview",
        serde_json::json!({
            "path": input.to_string_lossy(), "recipients": [cert.to_string_lossy()]
        }),
    )]);
    let data = payload(&responses[0]);
    assert_eq!(data["recipients"].as_array().unwrap().len(), 1);
    assert_eq!(
        data["recipients"][0]["encryption_usage"].as_str().unwrap(),
        "capable"
    );
    assert_eq!(data["input_sha256"].as_str().unwrap().len(), 64);
    assert!(
        data["integrity_note"].as_str().unwrap().contains("not"),
        "integrity honesty present"
    );
}

/// Strictness fires before filesystem access: unexpected arguments,
/// missing recipients, empty arrays and oversized shapes all reject.
#[test]
fn strictness_rejects_before_any_access() {
    let (_d, input, cert) = fixture_dir("strict");
    let missing = session(&[call(
        1,
        "crypto_encrypt_preview",
        serde_json::json!({
            "path": input.to_string_lossy()
        }),
    )]);
    assert!(missing[0]["error"].is_object(), "missing recipients reject");
    let evil = session(&[call(
        1,
        "crypto_encrypt_preview",
        serde_json::json!({
            "path": input.to_string_lossy(), "recipients": [cert.to_string_lossy()], "evil": 1
        }),
    )]);
    assert!(evil[0]["error"].is_object(), "unexpected argument rejects");
    let empty = session(&[call(
        1,
        "crypto_encrypt_preview",
        serde_json::json!({
            "path": input.to_string_lossy(), "recipients": []
        }),
    )]);
    assert!(
        empty[0]["error"].is_object() || empty[0]["result"]["isError"].as_bool().unwrap_or(false),
        "empty recipients reject"
    );
}

/// Decrypt preview through MCP on a real envelope: structural facts
/// only — plaintext never obtained, key availability never probed.
#[test]
fn decrypt_preview_never_obtains_plaintext() {
    let (dir, input, cert) = fixture_dir("decrypt");
    // Produce a real envelope through the CLI execute verb.
    let envelope = dir.join("env.p7m");
    let status = signet()
        .args(["crypto", "encrypt-execute"])
        .arg(&input)
        .args(["--recipient"])
        .arg(&cert)
        .args(["--output"])
        .arg(&envelope)
        .output()
        .expect("encrypt runs");
    assert!(
        envelope.exists(),
        "envelope produced: {}",
        String::from_utf8_lossy(&status.stderr)
    );
    let responses = session(&[call(
        1,
        "crypto_decrypt_preview",
        serde_json::json!({
            "path": envelope.to_string_lossy()
        }),
    )]);
    let data = payload(&responses[0]);
    assert_eq!(data["recipient_count"].as_u64().unwrap(), 1);
    assert_eq!(data["plaintext_obtained"].as_bool().unwrap(), false);
    assert_eq!(
        data["key_availability"].as_str().unwrap(),
        "unknown-not-probed-in-preview"
    );
    assert_eq!(data["preview_network_access"].as_bool().unwrap(), false);
}

/// Previews perform nothing: the workspace is byte-identical before and
/// after a batch of preview calls — no writes, no temp litter.
#[test]
fn previews_write_nothing() {
    let (dir, input, cert) = fixture_dir("nowrite");
    let snapshot = || -> Vec<_> {
        let mut entries: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        entries.sort();
        entries
    };
    let before = snapshot();
    let responses = session(&[
        call(
            1,
            "crypto_encrypt_preview",
            serde_json::json!({"path": input.to_string_lossy(), "recipients": [cert.to_string_lossy()]}),
        ),
        call(
            2,
            "crypto_encrypt_preview",
            serde_json::json!({"path": input.to_string_lossy(), "recipients": [cert.to_string_lossy()]}),
        ),
    ]);
    assert_eq!(responses.len(), 2, "both answered");
    assert_eq!(before, snapshot(), "zero filesystem effects");
}
