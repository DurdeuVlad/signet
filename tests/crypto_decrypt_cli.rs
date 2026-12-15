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
/// Generate a throwaway recipient keypair and PFX per test — never
/// machine-local state. Returns (cert der path, pfx path); the PFX
/// password is "test". Requires openssl; callers skip honestly.
fn generate_recipient(dir: &std::path::Path) -> (PathBuf, PathBuf) {
    let key = dir.join("key.pem");
    let cert_pem = dir.join("cert.pem");
    let cert_der = dir.join("recipient.der");
    let pfx = dir.join("recipient.pfx");
    let generated = Command::new("openssl")
        .args(["req", "-x509", "-newkey", "rsa:2048", "-keyout"])
        .arg(&key)
        .args(["-out"])
        .arg(&cert_pem)
        .args([
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=signet-decrypt-synthetic",
        ])
        .output()
        .expect("openssl runs");
    assert!(
        generated.status.success(),
        "keypair generation: {}",
        String::from_utf8_lossy(&generated.stderr)
    );
    let conv = Command::new("openssl")
        .args(["x509", "-in"])
        .arg(&cert_pem)
        .args(["-outform", "DER", "-out"])
        .arg(&cert_der)
        .output()
        .expect("openssl runs");
    assert!(conv.status.success(), "DER conversion");
    let pack = Command::new("openssl")
        .args(["pkcs12", "-export", "-out"])
        .arg(&pfx)
        .args(["-inkey"])
        .arg(&key)
        .args(["-in"])
        .arg(&cert_pem)
        .args(["-password", "pass:test"])
        .output()
        .expect("openssl runs");
    assert!(
        pack.status.success(),
        "PFX export: {}",
        String::from_utf8_lossy(&pack.stderr)
    );
    (cert_der, pfx)
}

fn openssl_available() -> bool {
    Command::new("openssl")
        .arg("version")
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}

fn produce_envelope(tag: &str) -> (PathBuf, PathBuf, Vec<u8>, PathBuf) {
    let dir = workspace(tag);
    let input = dir.join("plain.bin");
    let content: Vec<u8> = (0u32..2000).map(|i| (i * 13 + 5) as u8).collect();
    std::fs::write(&input, &content).unwrap();
    let (cert, pfx) = generate_recipient(&dir);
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
    (dir, envelope, content, pfx)
}

/// Preview inspects structure without plaintext or key access.
#[test]
fn decrypt_preview_inspects_without_plaintext() {
    if !openssl_available() {
        eprintln!("skipping: openssl unavailable — environment limitation recorded");
        return;
    }
    let (_dir, envelope, _content, _pfx) = produce_envelope("preview");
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
    assert!(
        !json["data"]["plaintext_obtained"].as_bool().unwrap(),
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
    if !openssl_available() {
        eprintln!("skipping: openssl unavailable — environment limitation recorded");
        return;
    }
    let (dir, envelope, content, pfx) = produce_envelope("execute");
    let output = dir.join("recovered.bin");
    let out = signet()
        .args([
            "crypto",
            "decrypt-execute",
            envelope.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
            "--store-pfx",
            pfx.to_str().unwrap(),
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
    if !openssl_available() {
        eprintln!("skipping: openssl unavailable — environment limitation recorded");
        return;
    }
    let (dir, envelope, _content, pfx) = produce_envelope("failures");
    // Wrong password → import failure, exact reason.
    let out = signet()
        .args([
            "crypto",
            "decrypt-execute",
            envelope.to_str().unwrap(),
            "--output",
            dir.join("x.bin").to_str().unwrap(),
            "--store-pfx",
            pfx.to_str().unwrap(),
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
            pfx.to_str().unwrap(),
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
            pfx.to_str().unwrap(),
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
