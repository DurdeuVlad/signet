#![cfg(windows)]

//! MCP acceptance evidence for certificate_export_preview /
//! certificate_export_execute (issue #67 slice D): the full approval
//! ceremony through the agent surface — forged, replayed, mismatched
//! and drifted execution all refuse before any write.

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

fn der_bytes(der_hex: &str) -> Vec<u8> {
    (0..der_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&der_hex[i..i + 2], 16).unwrap())
        .collect()
}

fn workspace(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("signet-mcpexport-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_fixture(dir: &std::path::Path, der_hex: &str) -> std::path::PathBuf {
    let tokens = json!({
        "schema_version": "1.0",
        "tokens": [{
            "label": "TokenA",
            "manufacturer": "Synthetic Manufacturer",
            "model": "Synthetic Model",
            "serial": "9999",
            "certificate_access": "public",
            "certificates": [{
                "type": "x509-signing",
                "der_hex": der_hex,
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

fn s(value: &std::path::Path) -> String {
    value.to_string_lossy().replace('\\', "/")
}

fn mint_token(fixture: &std::path::Path, fp: &str, output: &std::path::Path) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_signet"))
        .args([
            "cert",
            "export-approve",
            "--fixture",
            &fixture.to_string_lossy(),
            "--fingerprint",
            fp,
            "--output",
            &output.to_string_lossy(),
            "--json",
        ])
        .output()
        .unwrap();
    let envelope: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        envelope["status"], "success",
        "CLI approve mints: {}",
        envelope
    );
    envelope["data"]["token"].as_str().unwrap().to_string()
}

#[test]
fn full_ceremony_cli_mint_mcp_execute_byte_exact() {
    let dir = workspace("ceremony");
    let cert_der = der(31);
    let fixture = write_fixture(&dir, &cert_der);
    let fp = fingerprint(&cert_der);
    let output = dir.join("exported.der");
    let token = mint_token(&fixture, &fp, &output);
    let responses = serve(
        &[frame(
            1,
            "certificate_export_execute",
            &format!(
                r#""fixture":"{}","fingerprint":"{fp}","output":"{}","approval":"{token}""#,
                s(&fixture),
                s(&output)
            ),
        )],
        &dir,
    );
    let text = responses[0].to_string();
    assert!(
        text.contains("\"isError\":false"),
        "execution succeeds: {text}"
    );
    assert!(text.contains("public_only"), "public-only honesty: {text}");
    assert_eq!(
        std::fs::read(&output).unwrap(),
        der_bytes(&cert_der),
        "byte-exact public DER"
    );
    // Replay — the same token must refuse with zero re-execution.
    let output_exists_len = std::fs::read(&output).unwrap().len();
    let responses2 = serve(
        &[frame(
            1,
            "certificate_export_execute",
            &format!(
                r#""fixture":"{}","fingerprint":"{fp}","output":"{}","approval":"{token}""#,
                s(&fixture),
                s(&output)
            ),
        )],
        &dir,
    );
    assert!(
        responses2[0].to_string().contains("approval-invalid")
            || responses2[0].to_string().contains("destination-exists"),
        "replay refuses: {}",
        responses2[0]
    );
    assert_eq!(
        std::fs::read(&output).unwrap().len(),
        output_exists_len,
        "zero re-execution"
    );
}

#[test]
fn forged_and_mismatched_approvals_refuse_before_any_write() {
    let dir = workspace("forged");
    let cert_der = der(32);
    let fixture = write_fixture(&dir, &cert_der);
    let fp = fingerprint(&cert_der);
    let output = dir.join("exported.der");
    // Forged token.
    let forged = "ab".repeat(32);
    let responses = serve(
        &[frame(
            1,
            "certificate_export_execute",
            &format!(
                r#""fixture":"{}","fingerprint":"{fp}","output":"{}","approval":"{forged}""#,
                s(&fixture),
                s(&output)
            ),
        )],
        &dir,
    );
    assert!(
        responses[0].to_string().contains("approval-invalid"),
        "forgery refuses: {}",
        responses[0]
    );
    assert!(!output.exists(), "no write on forgery");
    // Real token minted for a DIFFERENT destination — parameter mismatch.
    let other = dir.join("other.der");
    let token = mint_token(&fixture, &fp, &other);
    let responses2 = serve(
        &[frame(
            1,
            "certificate_export_execute",
            &format!(
                r#""fixture":"{}","fingerprint":"{fp}","output":"{}","approval":"{token}""#,
                s(&fixture),
                s(&output)
            ),
        )],
        &dir,
    );
    assert!(
        responses2[0].to_string().contains("approval-invalid"),
        "mismatch refuses: {}",
        responses2[0]
    );
    assert!(!output.exists(), "no write on parameter mismatch");
    assert!(
        !other.exists(),
        "mismatched approval never executes its own destination either"
    );
}

#[test]
fn fixture_drift_breaks_the_binding_itself() {
    let dir = workspace("drift");
    let cert_der = der(33);
    let fixture = write_fixture(&dir, &cert_der);
    let fp = fingerprint(&cert_der);
    let output = dir.join("exported.der");
    let token = mint_token(&fixture, &fp, &output);
    // Drift the fixture after minting — the digest inside the approved
    // parameters no longer matches recomputed reality.
    let drifted = std::fs::read_to_string(&fixture)
        .unwrap()
        .replace("9999", "0000");
    std::fs::write(&fixture, drifted).unwrap();
    let responses = serve(
        &[frame(
            1,
            "certificate_export_execute",
            &format!(
                r#""fixture":"{}","fingerprint":"{fp}","output":"{}","approval":"{token}""#,
                s(&fixture),
                s(&output)
            ),
        )],
        &dir,
    );
    assert!(
        responses[0].to_string().contains("approval-invalid"),
        "drift invalidates: {}",
        responses[0]
    );
    assert!(!output.exists(), "no write on drift");
}

#[test]
fn preview_matches_cli_semantics_and_never_writes() {
    let dir = workspace("preview");
    let cert_der = der(34);
    let fixture = write_fixture(&dir, &cert_der);
    let fp = fingerprint(&cert_der);
    let output = dir.join("exported.der");
    let responses = serve(
        &[frame(
            1,
            "certificate_export_preview",
            &format!(
                r#""fixture":"{}","fingerprint":"{fp}","output":"{}""#,
                s(&fixture),
                s(&output)
            ),
        )],
        &dir,
    );
    let text = responses[0].to_string();
    assert!(
        text.contains("\"isError\":false"),
        "preview succeeds: {text}"
    );
    assert!(
        text.contains("certificate_written"),
        "honesty field present"
    );
    assert!(
        text.contains("interactive-approval-required-for-execute"),
        "execute gate disclosed"
    );
    assert!(!output.exists(), "preview never writes");
    assert!(!text.contains("9999"), "serial never crosses the boundary");
}
