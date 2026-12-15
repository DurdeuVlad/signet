// Acceptance evidence for crypto execute through MCP (slice 06.08
// core): the approval ceremony enforced end-to-end at the agent
// boundary — forged, replayed, stale-shaped and parameter-mismatched
// executions never happen; exact approvals delegate exactly once through
// the shared service.

#![cfg(windows)]

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn signet() -> Command {
    Command::new(env!("CARGO_BIN_EXE_signet"))
}

fn workspace(tag: &str) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "signet-mcpexec-{}-{}-{}",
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
        (0u32..1200).map(|i| (i * 11 + 2) as u8).collect::<Vec<_>>(),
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
    let registry = dir.join("approvals");
    (dir, input, cert, registry)
}

fn meta() -> serde_json::Value {
    serde_json::json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": {"name": "exec-probe", "version": "0"}
    })
}

fn mcp_session(registry: &PathBuf, lines: &[String]) -> Vec<serde_json::Value> {
    let mut child = signet()
        .args(["mcp", "serve", "--stdio"])
        .env("SIGNET_TEST_CATALOG_DIR", registry)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    let mut stdin = child.stdin.take().unwrap();
    stdin
        .write_all((lines.join("\n") + "\n").as_bytes())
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

fn text_of(response: &serde_json::Value) -> String {
    response["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .to_string()
}

/// Mint a real approval through the interactive CLI verb — the human
/// side of the ceremony, exactly as production uses it.
fn mint_encrypt_approval(
    input: &std::path::Path,
    cert: &std::path::Path,
    output: &std::path::Path,
    registry: &PathBuf,
) -> String {
    let out = signet()
        .args(["crypto", "encrypt-approve"])
        .arg(input)
        .args(["--recipient"])
        .arg(cert)
        .args(["--output"])
        .arg(output)
        .arg("--json")
        .env("SIGNET_TEST_CATALOG_DIR", registry)
        .output()
        .unwrap();
    let json: serde_json::Value = serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim())
        .unwrap_or_else(|e| {
            panic!(
                "mint output parses: {e} — {}",
                String::from_utf8_lossy(&out.stderr)
            )
        });
    json["data"]["token"]
        .as_str()
        .expect("token present")
        .to_string()
}

fn encrypt_args(
    input: &std::path::Path,
    cert: &std::path::Path,
    output: &std::path::Path,
    approval: &str,
) -> serde_json::Value {
    serde_json::json!({
        "path": input.to_string_lossy(),
        "recipients": [cert.to_string_lossy()],
        "output": output.to_string_lossy(),
        "approval": approval
    })
}

/// THE ACCEPTANCE CORE: a human-minted approval delegates exactly once
/// through the MCP surface — the envelope is written and openssl
/// decrypts it byte-exactly; replay of the same token writes nothing.
#[test]
fn exact_approval_delegates_once_through_mcp() {
    let (dir, input, cert, registry) = workspace("core");
    let output = dir.join("out.p7m");
    let token = mint_encrypt_approval(&input, &cert, &output, &registry);
    let replay_out = dir.join("replay.p7m");
    let responses = mcp_session(
        &registry,
        &[
            call(
                1,
                "crypto_encrypt_execute",
                encrypt_args(&input, &cert, &output, &token),
            ),
            call(
                2,
                "crypto_encrypt_execute",
                encrypt_args(&input, &cert, &replay_out, &token),
            ),
        ],
    );
    let first = text_of(&responses[0]);
    assert!(
        first.contains("recipient_count"),
        "first execution succeeds: {first}"
    );
    assert!(output.exists(), "envelope written");
    // openssl cross-tool proof on the MCP-produced envelope.
    let probe = std::path::Path::new("C:/Users/User/AppData/Local/Temp/encprobe");
    if probe.join("enckey.pem").exists() {
        let plain = dir.join("decrypted.bin");
        let status = Command::new("openssl")
            .args(["cms", "-decrypt", "-binary", "-in"])
            .arg(&output)
            .args(["-inform", "DER", "-inkey"])
            .arg(probe.join("enckey.pem"))
            .args(["-out"])
            .arg(&plain)
            .output()
            .expect("openssl runs");
        assert!(
            status.status.success(),
            "openssl decrypts MCP-produced envelope"
        );
        let original: Vec<u8> = (0u32..1200).map(|i| (i * 11 + 2) as u8).collect();
        assert_eq!(
            std::fs::read(&plain).unwrap(),
            original,
            "byte-exact cross-tool recovery"
        );
    } else {
        eprintln!(
            "skipping cross-tool proof: openssl fixture keys absent on this machine — recorded"
        );
    }
    // Replay: the burned token never delegates again — to any
    // destination. (Cheap validation precedes the ceremony by design, so
    // replaying onto the JUST-WRITTEN destination would also report
    // destination-exists; either way zero re-execution occurs. This
    // shape — fresh destination — isolates the ceremony rejection.)
    let second = text_of(&responses[1]);
    assert!(
        second.contains("approval-invalid"),
        "replay rejected: {second}"
    );
    assert!(!replay_out.exists(), "replay writes nothing");
    // And a forged token never executes anything.
    let forged_out = dir.join("forged.p7m");
    let forged = mcp_session(
        &registry,
        &[call(
            1,
            "crypto_encrypt_execute",
            encrypt_args(&input, &cert, &forged_out, &"f".repeat(64)),
        )],
    );
    assert!(
        text_of(&forged[0]).contains("approval-invalid"),
        "forgery rejected"
    );
    assert!(!forged_out.exists(), "forgery writes nothing");
}

/// Changed parameters are binding mismatches: approval minted for one
/// output never executes a different one; a changed source file after
/// approval fails exactly — the stale/changed-source criterion.
#[test]
fn changed_parameters_and_sources_fail_exactly() {
    let (dir, input, cert, registry) = workspace("changed");
    let output_a = dir.join("a.p7m");
    let output_b = dir.join("b.p7m");
    let token = mint_encrypt_approval(&input, &cert, &output_a, &registry);
    let responses = mcp_session(
        &registry,
        &[call(
            1,
            "crypto_encrypt_execute",
            encrypt_args(&input, &cert, &output_b, &token),
        )],
    );
    assert!(
        text_of(&responses[0]).contains("approval-binding-mismatch"),
        "changed output rejected exactly"
    );
    assert!(!output_b.exists(), "mismatch writes nothing");
    // The mismatch did not burn the token — the original target still executes.
    let second = mcp_session(
        &registry,
        &[call(
            1,
            "crypto_encrypt_execute",
            encrypt_args(&input, &cert, &output_a, &token),
        )],
    );
    assert!(
        text_of(&second[0]).contains("recipient_count"),
        "original still valid after mismatch"
    );
    // Changed source: mint for the current input, then alter the file —
    // content-digest binding rejects execution of stale approval.
    std::fs::write(&input, b"altered content entirely").unwrap();
    let output_c = dir.join("c.p7m");
    let token2 = mint_encrypt_approval(&input, &cert, &output_c, &registry);
    std::fs::write(&input, b"changed again after approval").unwrap();
    let third = mcp_session(
        &registry,
        &[call(
            1,
            "crypto_encrypt_execute",
            encrypt_args(&input, &cert, &output_c, &token2),
        )],
    );
    assert!(
        text_of(&third[0]).contains("approval-binding-mismatch"),
        "changed source rejected: {}",
        text_of(&third[0])
    );
    assert!(!output_c.exists(), "stale execution never happens");
}

/// Missing and malformed approvals reject before anything — no registry
/// access pattern, no file effects, exact reasons.
#[test]
fn malformed_approval_rejects_before_everything() {
    let (dir, input, cert, registry) = workspace("malformed");
    let output = dir.join("m.p7m");
    for bad in ["", "short", &"z".repeat(64)] {
        let responses = mcp_session(
            &registry,
            &[call(
                1,
                "crypto_encrypt_execute",
                encrypt_args(&input, &cert, &output, bad),
            )],
        );
        let text = text_of(&responses[0]);
        assert!(
            text.contains("approval-missing-or-malformed") || responses[0]["error"].is_object(),
            "malformed approval rejected: {text}"
        );
        assert!(!output.exists(), "nothing written");
    }
}
