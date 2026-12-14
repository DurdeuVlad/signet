//! Process-level acceptance evidence for the user-scoped vault (15.02):
//! piped input is refused before any value entry; vault plaintext is
//! limited to framing; corruption never falls back to plaintext nor
//! overwrites the original; leading zeroes survive (ID01/ID10).

use std::io::Write as _;
use std::path::PathBuf;

fn dir_for(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("signet-vaultacc-{label}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn cli_with_stdin(
    args: &[&str],
    stdin_bytes: &[u8],
    catalog_dir: &PathBuf,
) -> (String, String, i32) {
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(args)
        .env("SIGNET_TEST_CATALOG_DIR", catalog_dir)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(stdin_bytes)
        .unwrap_or(());
    let output = child.wait_with_output().unwrap();
    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
        output.status.code().unwrap_or(-1),
    )
}

#[test]
fn piped_input_is_refused_before_any_value_entry() {
    let dir = dir_for("pipe");
    // An agent attempting to feed a value through stdin must fail: the
    // private UI refuses non-terminal input before any prompt.
    let (stdout, _, _) = cli_with_stdin(
        &["identity", "setup", "--json"],
        b"n\nPersonal\nf\n1\ncnp\n0012345678901\nq\n",
        &dir,
    );
    assert!(stdout.contains("private-console-unavailable"), "{stdout}");
    // Nothing was created — no catalog identity, no vault at all.
    assert!(!dir.join("identity-vault.bin").exists());
}

#[test]
fn library_roundtrip_preserves_leading_zeroes_with_no_plaintext() {
    let dir = dir_for("roundtrip");
    let mut vault = signet::vault::load(&dir).unwrap();
    vault.set_field("id-1", "cnp", "0012345678901").unwrap();
    vault.set_field("id-1", "pin-like", "0000").unwrap();
    vault.save().unwrap();
    let raw = std::fs::read(dir.join("identity-vault.bin")).unwrap();
    let text = String::from_utf8_lossy(&raw);
    for secret in ["0012345678901", "0000", "cnp", "pin-like", "id-1"] {
        assert!(
            !text.contains(secret),
            "plaintext fragment {secret} in vault file"
        );
    }
    let reloaded = signet::vault::load(&dir).unwrap();
    assert_eq!(
        reloaded.field_value("id-1", "cnp").as_deref(),
        Some("0012345678901")
    );
    assert_eq!(
        reloaded.field_value("id-1", "pin-like").as_deref(),
        Some("0000")
    );
    assert_eq!(reloaded.revision(), 1);
    // Second commit increments the revision monotonically.
    let mut vault = signet::vault::load(&dir).unwrap();
    vault.set_field("id-1", "other", "1").unwrap();
    vault.save().unwrap();
    assert_eq!(signet::vault::load(&dir).unwrap().revision(), 2);
}

#[test]
fn corruption_never_falls_back_to_plaintext_nor_overwrites() {
    let dir = dir_for("corrupt");
    let mut vault = signet::vault::load(&dir).unwrap();
    vault.set_field("id-1", "cnp", "0012345678901").unwrap();
    vault.save().unwrap();
    let path = dir.join("identity-vault.bin");
    let original = std::fs::read(&path).unwrap();
    // Byte-flip corruption — DPAPI integrity must reject.
    let mut corrupted = original.clone();
    let len = corrupted.len();
    corrupted[len - 1] ^= 0xFF;
    std::fs::write(&path, &corrupted).unwrap();
    assert!(matches!(
        signet::vault::load(&dir),
        Err(signet::vault::VaultError::Corrupt)
    ));
    // Truncation corruption likewise.
    std::fs::write(&path, &original[..original.len() / 2]).unwrap();
    assert!(matches!(
        signet::vault::load(&dir),
        Err(signet::vault::VaultError::Corrupt)
    ));
    // Random garbage with valid magic.
    let mut garbage = b"SGNVLT01".to_vec();
    garbage.extend_from_slice(&[0x41; 64]);
    std::fs::write(&path, &garbage).unwrap();
    assert!(matches!(
        signet::vault::load(&dir),
        Err(signet::vault::VaultError::Corrupt)
    ));
    // A failed load never rewrites the file: bytes are exactly as left.
    assert_eq!(std::fs::read(&path).unwrap(), garbage);
}

#[test]
fn wrong_magic_is_corruption_not_absent() {
    let dir = dir_for("magic");
    // A file that exists but is not a vault must never be treated as an
    // empty vault — that would silently destroy data on next save.
    std::fs::write(dir.join("identity-vault.bin"), b"plain json {}").unwrap();
    assert!(matches!(
        signet::vault::load(&dir),
        Err(signet::vault::VaultError::Corrupt)
    ));
}

#[test]
fn field_validation_rejects_injection_shaped_keys_and_oversize() {
    let dir = dir_for("valid");
    let mut vault = signet::vault::load(&dir).unwrap();
    for bad_key in [
        "",
        "with space",
        "with\"quote",
        "with\nnewline",
        "with/slash",
    ] {
        assert!(vault.set_field("id-1", bad_key, "x").is_err(), "{bad_key}");
    }
    let oversized = "x".repeat(4097);
    assert!(vault.set_field("id-1", "k", &oversized).is_err());
    // Unicode values are exact strings and survive intact.
    vault.set_field("id-1", "name", "Țările 0007 文件").unwrap();
    vault.save().unwrap();
    assert_eq!(
        signet::vault::load(&dir)
            .unwrap()
            .field_value("id-1", "name")
            .as_deref(),
        Some("Țările 0007 文件")
    );
}
