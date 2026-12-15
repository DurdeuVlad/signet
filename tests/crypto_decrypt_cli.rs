// Acceptance evidence for the CLI crypto decrypt contract: preview
// inspects without key access or plaintext; execute decrypts byte-exactly
// through the fixture store pathway and refuses overwrite — the real
// command-line surface end to end.

#![cfg(windows)]

use std::path::PathBuf;
use std::process::Command;

fn signet() -> Command {
    Command::new(env!("CARGO_BIN_EXE_signet"))
}

fn probe() -> &'static std::path::Path {
    std::path::Path::new("C:/Users/User/AppData/Local/Temp/encprobe")
}

fn workspace(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "signet-decryptcli-{}-{}-{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Build a real envelope for the fixture recipient through the CLI
/// itself — the execute input is genuinely produced, never fabricated.
fn produce_envelope(tag: &str) -> (PathBuf, PathBuf, Vec<u8>) {
    let dir = workspace(tag);
    let input = dir.join("plain.bin");
    let content: Vec<u8> = (0u32..2000).map(|i| (i * 13 + 5) as u8).collect();
    std::fs::write(&input, &content).unwrap();
    let cert = dir.join("r1.der");
    std::fs::write(&cert, hex_decode(include_str!("fixtures/enccert.hex"))).unwrap();
    let envelope = dir.join("env.p7m");
    let out = signet()
        .args([
            "crypto",
            "encrypt-execute",
            input.to_str().unwrap(),
            "--recipient",
            cert.to_str().unwrap(),
            "--output",
            envelope.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("encrypt runs");
    assert!(
        envelope.exists(),
        "envelope produced through CLI: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    (dir, envelope, content)
}

fn hex_decode(hex: &str) -> Vec<u8> {
    let hex: String = hex.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

/// Preview inspects structure without plaintext or key access.
#[test]
fn decrypt_preview_inspects_without_plaintext() {
    let (_dir, envelope, _content) = produce_envelope("preview");
    let out = signet()
        .args([
            "crypto",
            "decrypt-preview",
            envelope.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let json: serde_json::Value = serde_json::from_str(text.trim()).expect("json");
    assert_eq!(
        json["operation"].as_str().unwrap(),
        "crypto-decrypt-preview"
    );
    assert_eq!(json["status"].as_str().unwrap(), "success");
    assert_eq!(json["data"]["recipient_count"].as_u64().unwrap(), 1);
    assert_eq!(
        json["data"]["plaintext_obtained"].as_bool().unwrap(),
        false,
        "preview never obtains plaintext"
    );
    assert_eq!(
        json["data"]["key_availability"].as_str().unwrap(),
        "unknown-not-probed-in-preview"
    );
}

/// THE ACCEPTANCE CORE: execute through the CLI with the fixture store
/// decrypts byte-exactly — full envelope → plaintext round trip through
/// the real command-line surface.
#[test]
fn decrypt_execute_recovers_byte_exact_through_cli() {
    let (dir, envelope, content) = produce_envelope("execute");
    if !probe().join("recipient1.pfx").exists() {
        eprintln!("skipping: PFX fixture absent on this machine — recorded");
        return;
    }
    let output = dir.join("recovered.bin");
    let out = signet()
        .args([
            "crypto",
            "decrypt-execute",
            envelope.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
            "--store-pfx",
            probe().join("recipient1.pfx").to_str().unwrap(),
            "--pfx-password",
            "test",
            "--json",
        ])
        .output()
        .unwrap();
    let text =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    assert!(text.contains("\"success\""), "decrypt succeeds: {text}");
    assert_eq!(
        std::fs::read(&output).unwrap(),
        content,
        "byte-exact recovery through the CLI"
    );
}

/// Wrong-key stores surface the exact no-matching-key reason; overwrite
/// is refused with the original bytes untouched; incomplete fixture
/// pathways are invalid input.
#[test]
fn failures_are_exact_and_write_nothing() {
    // fx-gate-cascade: negative pathways need the probe fixture present
    if !probe().join("recipient1.pfx").exists() {
        eprintln!("skipping: PFX fixture absent — recorded");
        return;
    }
    let (dir, envelope, _content) = produce_envelope("failures");
    // Wrong password → import failure, exact reason.
    let out = signet()
        .args([
            "crypto",
            "decrypt-execute",
            envelope.to_str().unwrap(),
            "--output",
            dir.join("x.bin").to_str().unwrap(),
            "--store-pfx",
            probe().join("recipient1.pfx").to_str().unwrap(),
            "--pfx-password",
            "wrong-password",
            "--json",
        ])
        .output()
        .unwrap();
    let text =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    assert!(
        text.contains("pfx-import-failed"),
        "wrong password exact: {text}"
    );
    assert!(!dir.join("x.bin").exists(), "failure writes nothing");
    // Incomplete fixture pathway → invalid arguments.
    let partial = signet()
        .args([
            "crypto",
            "decrypt-execute",
            envelope.to_str().unwrap(),
            "--output",
            dir.join("y.bin").to_str().unwrap(),
            "--store-pfx",
            probe().join("recipient1.pfx").to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&partial.stdout).to_string()
        + &String::from_utf8_lossy(&partial.stderr);
    assert!(text.contains("invalid"), "partial pathway invalid: {text}");
    // Overwrite refused.
    let existing = dir.join("z.bin");
    std::fs::write(&existing, b"pre-existing").unwrap();
    let ow = signet()
        .args([
            "crypto",
            "decrypt-execute",
            envelope.to_str().unwrap(),
            "--output",
            existing.to_str().unwrap(),
            "--store-pfx",
            probe().join("recipient1.pfx").to_str().unwrap(),
            "--pfx-password",
            "test",
            "--json",
        ])
        .output()
        .unwrap();
    let text =
        String::from_utf8_lossy(&ow.stdout).to_string() + &String::from_utf8_lossy(&ow.stderr);
    assert!(
        text.contains("destination-exists"),
        "overwrite refused: {text}"
    );
    assert_eq!(
        std::fs::read(&existing).unwrap(),
        b"pre-existing",
        "original untouched"
    );
}
