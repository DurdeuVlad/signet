//! Acceptance evidence for launcher switching (slice 14.03, I02 shape):
//! prior launcher preserved byte-exact, rollback restores exactly,
//! verification after write, missing staged binary refuses.
//!
//! Byte strings are built numerically — CRLF sequences and non-ASCII
//! bytes are pushed as u8 values so no escape sequence can be corrupted
//! by authoring toolchains.

use signet::launcher::{LauncherError, rollback_launcher, switch_launcher};

fn workspace(tag: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "signet-launcher-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&path).unwrap();
    path
}

fn crlf() -> [u8; 2] {
    [13u8, 10u8]
}

fn python_shim_bytes() -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"@echo off");
    bytes.extend_from_slice(&crlf());
    bytes.extend_from_slice(b"rem legacy python pfa-sign shim");
    bytes.extend_from_slice(&crlf());
    bytes.extend_from_slice(b"python -m pfa %*");
    bytes.extend_from_slice(&crlf());
    bytes
}

/// I02 core: existing Python-era launcher preserved byte-exact while
/// the new launcher resolves the staged binary — verified after write.
#[test]
fn switch_preserves_prior_and_verifies() {
    let dir = workspace("switch");
    let staged = dir.join("signet abc.exe"); // space in name: quoting matters
    std::fs::write(&staged, b"staged binary bytes").unwrap();
    let launcher = dir.join("signet.cmd");
    let shim = python_shim_bytes();
    std::fs::write(&launcher, &shim).unwrap();
    let backup = dir.join("signet.cmd.backup");
    let receipt = switch_launcher(&launcher, &staged, &backup).expect("switches");
    assert!(receipt.prior_existed);
    assert!(
        receipt.prior_bytes_preserved,
        "python shim preserved, never discarded"
    );
    assert!(receipt.verified_after_write);
    assert_eq!(std::fs::read(&backup).unwrap(), shim, "exact preservation");
    let written = std::fs::read_to_string(&launcher).unwrap();
    assert!(written.contains("signet abc.exe"));
    assert!(written.contains('"'), "quoted for spaces");
    assert!(written.contains("%*"), "arguments forwarded");
}

/// Missing staged binary refuses before touching anything.
#[test]
fn missing_staged_binary_touches_nothing() {
    let dir = workspace("missing");
    let launcher = dir.join("signet.cmd");
    std::fs::write(&launcher, b"precious existing").unwrap();
    let backup = dir.join("backup");
    assert_eq!(
        switch_launcher(&launcher, &dir.join("absent.exe"), &backup).expect_err("refuses"),
        LauncherError::StagedBinaryMissing
    );
    assert_eq!(
        std::fs::read(&launcher).unwrap(),
        b"precious existing",
        "untouched"
    );
    assert!(!backup.exists(), "no spurious backup");
}

/// Rollback restores the exact prior launcher bytes — I02's exact-
/// restoration requirement, including non-ASCII byte fidelity.
#[test]
fn rollback_restores_exact_prior() {
    let dir = workspace("rollback");
    let staged = dir.join("staged.exe");
    std::fs::write(&staged, b"staged").unwrap();
    let launcher = dir.join("signet.cmd");
    let mut prior = b"exact prior launcher bytes with unicode: caf".to_vec();
    prior.push(0xC3u8);
    prior.push(0xA9u8);
    std::fs::write(&launcher, &prior).unwrap();
    let backup = dir.join("backup");
    switch_launcher(&launcher, &staged, &backup).expect("switches");
    rollback_launcher(&launcher, &backup).expect("rolls back");
    assert_eq!(
        std::fs::read(&launcher).unwrap(),
        prior,
        "byte-exact restoration"
    );
    assert!(!backup.exists(), "backup consumed — no cascade");
}

/// Fresh install: no prior launcher honestly distinguished.
#[test]
fn fresh_install_distinguished() {
    let dir = workspace("fresh");
    let staged = dir.join("staged.exe");
    std::fs::write(&staged, b"staged").unwrap();
    let launcher = dir.join("signet.cmd");
    let backup = dir.join("backup");
    let receipt = switch_launcher(&launcher, &staged, &backup).expect("switches");
    assert!(!receipt.prior_existed);
    assert!(receipt.backup_path.is_none());
}
