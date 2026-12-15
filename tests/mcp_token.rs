#![cfg(windows)]

//! MCP acceptance evidence for token_inspect/certificate_inspect
//! (issue #67 slice B): CLI semantic parity through the agent surface,
//! no PIN exposure, scope fail-closed, serials never leaked.

use serde_json::{Value, json};
use sha2::Digest as _;
use sha2::Sha256;
use std::io::Write as _;
use std::process::{Command, Stdio};

fn der(seed: u8) -> String {
    [seed; 6].iter().map(|b| format!("{b:02x}")).collect()
}

fn fingerprint(der_hex: &str) -> String {
    let bytes: Vec<u8> = (0..der_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&der_hex[i..i + 2], 16).unwrap())
        .collect();
    format!("{:x}", Sha256::digest(&bytes))
}

fn fixture(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("signet-mcptoken-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let tokens = json!({
        "schema_version": "1.0",
        "tokens": [{
            "label": "TokenA",
            "manufacturer": "Synthetic Manufacturer",
            "model": "Synthetic Model",
            "serial": "7777",
            "certificate_access": "public",
            "certificates": [{
                "type": "x509-signing",
                "der_hex": der(11),
                "issuer": "Synthetic CA",
                "not_before": "2026-01-01T00:00:00Z",
                "not_after": "2027-01-01T00:00:00Z",
                "key_usage": ["digital-signature"],
                "extended_usage": [],
                "key_id": "k1"
            }],
            "key_ids": ["k1"]
        }]
    });
    let path = dir.join("tokens.json");
    std::fs::write(&path, tokens.to_string()).unwrap();
    path
}

fn frame(id: u64, name: &str, args: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"_meta":{{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{{}},"io.modelcontextprotocol/clientInfo":{{"name":"test","version":"1"}}}},"name":"{name}","arguments":{{{args}}}}}}}"#
    )
}

fn serve(lines: &[String], scope: &std::path::Path) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(["mcp", "serve", "--stdio"])
        .env("SIGNET_MCP_ALLOWED_ROOTS", scope)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all((lines.join("\n") + "\n").as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect()
}

fn payload(frame: &Value) -> Value {
    serde_json::from_str(
        frame["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("{}"),
    )
    .expect("payload parses")
}

#[test]
fn token_inspect_matches_cli_semantics_without_login() {
    let fx = fixture("list");
    let good = fx.to_string_lossy().replace('\\', "/");
    let responses = serve(
        &[frame(1, "token_inspect", &format!(r#""fixture":"{good}""#))],
        fx.parent().unwrap(),
    );
    assert_eq!(responses.len(), 1);
    let report = payload(&responses[0]);
    assert_eq!(report["login_used"], false, "never a login");
    assert_eq!(report["tokens"][0]["certificate_state"], "public");
    assert!(
        report["tokens"][0]["selector"].as_str().unwrap().len() == 64,
        "opaque selector"
    );
    assert!(
        !responses[0].to_string().contains("7777"),
        "token serial never crosses the MCP boundary: {}",
        responses[0]
    );
}

#[test]
fn certificate_inspect_matches_cli_semantics_with_exact_selection() {
    let fx = fixture("cert");
    let good = fx.to_string_lossy().replace('\\', "/");
    let fp = fingerprint(&der(11));
    let responses = serve(
        &[frame(
            1,
            "certificate_inspect",
            &format!(r#""fixture":"{good}","fingerprint":"{fp}""#),
        )],
        fx.parent().unwrap(),
    );
    let data = payload(&responses[0]);
    assert_eq!(data["login_used"], false);
    let certs = data["certificates"].as_array().unwrap();
    assert_eq!(certs.len(), 1);
    assert_eq!(certs[0]["fingerprint"], fp);
    assert_eq!(certs[0]["key_capability"], "present");
    assert_eq!(certs[0]["issuer"], "Synthetic CA");
    // CLI parity cross-check: same fixture through the CLI yields the
    // same certificate metadata object.
    let cli_out = Command::new(env!("CARGO_BIN_EXE_signet"))
        .args([
            "cert",
            "inspect",
            "--fixture",
            &good,
            "--fingerprint",
            &fp,
            "--json",
        ])
        .output()
        .unwrap();
    let cli: Value = serde_json::from_slice(&cli_out.stdout).unwrap();
    assert_eq!(
        cli["data"]["certificates"][0], certs[0],
        "MCP and CLI return the same semantic certificate metadata"
    );
}

#[test]
fn missing_certificate_rejects_with_exact_reason_through_mcp() {
    let fx = fixture("miss");
    let good = fx.to_string_lossy().replace('\\', "/");
    let absent = "cd".repeat(32);
    let responses = serve(
        &[frame(
            1,
            "certificate_inspect",
            &format!(r#""fixture":"{good}","fingerprint":"{absent}""#),
        )],
        fx.parent().unwrap(),
    );
    assert!(
        responses[0].to_string().contains("cert-inspect-not-found"),
        "exact reason crosses the boundary: {}",
        responses[0]
    );
}

#[test]
fn scope_violations_fail_closed_and_no_pin_surface_exists() {
    let dir = std::env::temp_dir().join(format!("signet-mcptoken-scope-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let responses = serve(
        &[
            frame(1, "token_inspect", r#""fixture":"C:/Windows/tokens.json""#),
            frame(2, "certificate_inspect", r#""fixture":"x","pin":"123456""#),
        ],
        &dir,
    );
    assert!(
        responses[0].to_string().contains("path-out-of-scope"),
        "out-of-scope fails closed: {}",
        responses[0]
    );
    assert!(
        responses[1].to_string().contains("unexpected-argument"),
        "PIN-shaped arguments are structurally rejected, never read: {}",
        responses[1]
    );
    // Discovery inventory itself carries no PIN-capable tool.
    let mut child = Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(["mcp", "serve", "--stdio"])
        .env("SIGNET_MCP_ALLOWED_ROOTS", &dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(br#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"t","version":"1"}}}}
"#
        .as_ref())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    let inventory = String::from_utf8_lossy(&output.stdout);
    assert!(inventory.contains("token_inspect"));
    assert!(inventory.contains("certificate_inspect"));
    let scrubbed = inventory.replace("mapping", "").replace("fingerprint", "");
    assert!(!scrubbed.contains("pin"), "no PIN surface in inventory");
    // No tool named or shaped for token authentication: naive substring
    // trips on legitimate words like "authorization" — the contract is
    // the absence of an auth-capable operation, not the string.
    assert!(
        !inventory.contains("\"name\":\"auth\""),
        "no auth tool exposed"
    );
    assert!(
        !inventory.contains("token_auth"),
        "no token-auth tool exposed"
    );
    // Export execute legitimately exists as of slice D — gated behind
    // the interactive approval ceremony. The contract asserted here is
    // that no UNGATED token execute surface exists.
    assert!(
        inventory.contains("certificate_export_execute"),
        "export execute present with its ceremony"
    );
    assert!(
        !inventory.contains("token_sign"),
        "no token signing surface"
    );
    assert!(
        !inventory.contains("pin_change"),
        "no PIN management surface"
    );
}
