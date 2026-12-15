// Acceptance evidence for the execute approval ceremony (slice 06/11
// contract): random-nonce tokens bind exact operations, single-use
// consumption, expiry, and changed-source rejection — all before any
// execution. CLI minting validates exactly as execution would.

#![cfg(windows)]

use signet::approvals::{ApprovalError, consume, mint, param_digest};
use std::path::PathBuf;
use std::process::Command;

fn signet() -> Command {
    Command::new(env!("CARGO_BIN_EXE_signet"))
}

fn registry(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "signet-approvals-{}-{}-{}",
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

/// Tokens are unguessable random nonces: 64 hex chars (256 bits),
/// unique across mints, and never derivable from the parameters.
#[test]
fn tokens_are_random_unpredictable_nonces() {
    let dir = registry("random");
    let digest = param_digest("crypto-encrypt-execute", &["a", "b"]);
    let first = mint(&dir, "crypto-encrypt-execute", &digest, 1000).unwrap();
    let second = mint(&dir, "crypto-encrypt-execute", &digest, 1000).unwrap();
    assert_ne!(first, second, "same params mint distinct tokens");
    assert_eq!(first.len(), 64, "256 bits of hex");
    assert!(first.chars().all(|c| c.is_ascii_hexdigit()), "hex shape");
}

/// THE CEREMONY CORE: consume succeeds exactly once with exact binding;
/// replay, wrong operation, changed parameters, forged tokens and
/// expiry all fail — every rejection before any execution.
#[test]
fn consume_enforces_exact_single_use_fresh_binding() {
    let dir = registry("consume");
    let digest = param_digest(
        "crypto-encrypt-execute",
        &["inputhash", "outpath", "certdigests"],
    );
    let token = mint(&dir, "crypto-encrypt-execute", &digest, 1000).unwrap();
    assert!(
        consume(&dir, &token, "crypto-encrypt-execute", &digest, 1001).is_ok(),
        "exact consume succeeds"
    );
    assert_eq!(
        consume(&dir, &token, "crypto-encrypt-execute", &digest, 1002),
        Err(ApprovalError::ApprovalInvalid),
        "replay rejected"
    );
    let token2 = mint(&dir, "crypto-encrypt-execute", &digest, 1000).unwrap();
    assert_eq!(
        consume(&dir, &token2, "crypto-decrypt-execute", &digest, 1001),
        Err(ApprovalError::BindingMismatch),
        "wrong operation rejected exactly"
    );
    let token3 = mint(&dir, "crypto-encrypt-execute", &digest, 1000).unwrap();
    let changed = param_digest(
        "crypto-encrypt-execute",
        &["inputhash", "DIFFERENT", "certdigests"],
    );
    assert_eq!(
        consume(&dir, &token3, "crypto-encrypt-execute", &changed, 1001),
        Err(ApprovalError::BindingMismatch),
        "changed source rejected"
    );
    assert_eq!(
        consume(
            &dir,
            &"f".repeat(64),
            "crypto-encrypt-execute",
            &digest,
            1001
        ),
        Err(ApprovalError::ApprovalInvalid),
        "forgery fails"
    );
    let token4 = mint(&dir, "crypto-encrypt-execute", &digest, 1000).unwrap();
    assert_eq!(
        consume(
            &dir,
            &token4,
            "crypto-encrypt-execute",
            &digest,
            1000 + 31 * 60
        ),
        Err(ApprovalError::ApprovalInvalid),
        "stale rejected"
    );
    assert!(
        consume(&dir, &token2, "crypto-encrypt-execute", &digest, 1001).is_ok(),
        "mismatch did not burn the token"
    );
}

/// Expired and consumed entries are swept on mint — the registry never
/// grows unboundedly, and saturation is a bounded refusal.
#[test]
fn registry_sweeps_and_saturates_boundedly() {
    let dir = registry("sweep");
    let digest = param_digest("op", &["x"]);
    // Fill exactly to the ceiling — the cap is real.
    for _ in 0..64 {
        mint(&dir, "op", &digest, 100).unwrap();
    }
    // The 65th live entry is a bounded refusal, never unbounded growth.
    assert_eq!(
        mint(&dir, "op", &digest, 100),
        Err(ApprovalError::RegistrySaturated),
        "ceiling enforced"
    );
    // Entries minted at 100 expire at 1900; minting far later sweeps
    // them all — capacity frees exactly as expiry dictates.
    let token = mint(&dir, "op", &digest, 100 + 60 * 60).expect("sweep frees capacity");
    assert_eq!(token.len(), 64);
}

/// A corrupt registry fails closed — never panic, never guess, never
/// silently discard evidence into a fresh state.
#[test]
fn corrupt_registry_fails_closed() {
    let dir = registry("corrupt");
    std::fs::write(dir.join("execute-approvals.json"), b"not json at all{{{").unwrap();
    let digest = param_digest("op", &["x"]);
    assert_eq!(
        mint(&dir, "op", &digest, 1000),
        Err(ApprovalError::RegistryUnavailable),
        "mint fails closed"
    );
    assert_eq!(
        consume(&dir, "t", "op", &digest, 1000),
        Err(ApprovalError::RegistryUnavailable),
        "consume fails closed"
    );
    // The corrupt bytes are preserved — never auto-deleted.
    assert_eq!(
        std::fs::read(dir.join("execute-approvals.json")).unwrap(),
        b"not json at all{{{"
    );
}

/// The binding is byte-exact: digests differing in any parameter or
/// their ordering are different operations entirely.
#[test]
fn param_binding_is_byte_exact() {
    let base = param_digest("crypto-encrypt-execute", &["in", "out", "certs"]);
    assert_ne!(
        base,
        param_digest("crypto-encrypt-execute", &["in", "out", "other"]),
        "param difference"
    );
    assert_ne!(
        base,
        param_digest("crypto-encrypt-execute", &["in", "out"]),
        "arity difference"
    );
    assert_ne!(
        base,
        param_digest("crypto-decrypt-execute", &["in", "out", "certs"]),
        "operation difference"
    );
    assert_eq!(
        base,
        param_digest("crypto-encrypt-execute", &["in", "out", "certs"]),
        "deterministic"
    );
}

fn cli_workspace(tag: &str) -> (PathBuf, PathBuf, PathBuf) {
    let dir = registry(tag);
    let input = dir.join("input.bin");
    std::fs::write(
        &input,
        (0u32..500).map(|i| (i * 3 + 1) as u8).collect::<Vec<_>>(),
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

/// CLI minting validates exactly as execution: valid operations receive
/// tokens consumable against exactly these parameters.
#[test]
fn cli_minting_validates_before_token_exists() {
    let (dir, input, cert) = cli_workspace("climint");
    let output = dir.join("out.p7m");
    let approval_dir = dir.join("approvalstate");
    let minted = signet()
        .args(["crypto", "encrypt-approve"])
        .arg(&input)
        .args(["--recipient"])
        .arg(&cert)
        .args(["--output"])
        .arg(&output)
        .arg("--json")
        .env("SIGNET_TEST_CATALOG_DIR", &approval_dir)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&minted.stdout).to_string()
        + &String::from_utf8_lossy(&minted.stderr);
    assert!(
        text.contains("\"token\""),
        "token issued for valid operation: {text}"
    );
    let json: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&minted.stdout).trim()).unwrap();
    let token = json["data"]["token"].as_str().unwrap();
    let content = std::fs::read(&input).unwrap();
    let der = std::fs::read(&cert).unwrap();
    use sha2::Digest as _;
    let input_digest = format!("{:x}", sha2::Sha256::digest(&content));
    let cert_digest = format!("{:x}", sha2::Sha256::digest(&der));
    let digest = param_digest(
        "crypto-encrypt-execute",
        &[&input_digest, &output.to_string_lossy(), &cert_digest],
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    assert!(
        consume(&approval_dir, token, "crypto-encrypt-execute", &digest, now).is_ok(),
        "CLI-minted token consumes against exactly these parameters"
    );
}

/// A malformed recipient means no token — approval of invalid
/// operations is impossible.
#[test]
fn cli_minting_refuses_invalid_operations() {
    let (dir, input, _cert) = cli_workspace("clirefuse");
    let bad = dir.join("bad.der");
    std::fs::write(&bad, [0u8, 1, 2]).unwrap();
    let approval_dir = dir.join("approvalstate");
    let out = signet()
        .args(["crypto", "encrypt-approve"])
        .arg(&input)
        .args(["--recipient"])
        .arg(&bad)
        .args(["--output"])
        .arg(dir.join("o.p7m").to_str().unwrap())
        .arg("--json")
        .env("SIGNET_TEST_CATALOG_DIR", &approval_dir)
        .output()
        .unwrap();
    let text =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    assert!(
        text.contains("recipient-certificate-malformed"),
        "exact refusal: {text}"
    );
    assert!(
        !text.contains("\"token\":\""),
        "no token exists for invalid operations"
    );
}

/// decrypt-approve requires the production pathway: fixture flags are
/// invalid input, never silently dropped.
#[test]
fn decrypt_approve_rejects_fixture_pathway() {
    let (dir, input, _cert) = cli_workspace("decapprove");
    let out = signet()
        .args(["crypto", "decrypt-approve"])
        .arg(&input)
        .args(["--output"])
        .arg(dir.join("o.bin").to_str().unwrap())
        .args(["--store-pfx", "x.pfx", "--pfx-password", "p"])
        .arg("--json")
        .env("SIGNET_TEST_CATALOG_DIR", dir.join("approvalstate"))
        .output()
        .unwrap();
    let text =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    assert!(
        text.contains("invalid"),
        "fixture pathway invalid for approval: {text}"
    );
}
