// Acceptance evidence for the execute approval ceremony (slice 06/11
// contract): random-nonce tokens bind exact operations, single-use
// consumption, expiry, and changed-source rejection — all before any
// execution. CLI minting validates exactly as execution would.

#![cfg(windows)]

use signet::approvals::{consume, mint, param_digest, ApprovalError};
use std::path::PathBuf;

fn registry(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "signet-approvals-{}-{}-{}", tag, std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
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
    let digest = param_digest("crypto-encrypt-execute", &["inputhash", "outpath", "certdigests"]);
    let token = mint(&dir, "crypto-encrypt-execute", &digest, 1000).unwrap();
    assert!(consume(&dir, &token, "crypto-encrypt-execute", &digest, 1001).is_ok(), "exact consume succeeds");
    assert_eq!(consume(&dir, &token, "crypto-encrypt-execute", &digest, 1002), Err(ApprovalError::ApprovalInvalid), "replay rejected");
    let token2 = mint(&dir, "crypto-encrypt-execute", &digest, 1000).unwrap();
    assert_eq!(consume(&dir, &token2, "crypto-decrypt-execute", &digest, 1001), Err(ApprovalError::BindingMismatch), "wrong operation rejected exactly");
    let token3 = mint(&dir, "crypto-encrypt-execute", &digest, 1000).unwrap();
    let changed = param_digest("crypto-encrypt-execute", &["inputhash", "DIFFERENT", "certdigests"]);
    assert_eq!(consume(&dir, &token3, "crypto-encrypt-execute", &changed, 1001), Err(ApprovalError::BindingMismatch), "changed source rejected");
    assert_eq!(consume(&dir, &"f".repeat(64), "crypto-encrypt-execute", &digest, 1001), Err(ApprovalError::ApprovalInvalid), "forgery fails");
    let token4 = mint(&dir, "crypto-encrypt-execute", &digest, 1000).unwrap();
    assert_eq!(consume(&dir, &token4, "crypto-encrypt-execute", &digest, 1000 + 31 * 60), Err(ApprovalError::ApprovalInvalid), "stale rejected");
    assert!(consume(&dir, &token2, "crypto-encrypt-execute", &digest, 1001).is_ok(), "mismatch did not burn the token");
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
    assert_eq!(mint(&dir, "op", &digest, 100), Err(ApprovalError::RegistrySaturated), "ceiling enforced");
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
    assert_eq!(mint(&dir, "op", &digest, 1000), Err(ApprovalError::RegistryUnavailable), "mint fails closed");
    assert_eq!(consume(&dir, "t", "op", &digest, 1000), Err(ApprovalError::RegistryUnavailable), "consume fails closed");
    // The corrupt bytes are preserved — never auto-deleted.
    assert_eq!(std::fs::read(dir.join("execute-approvals.json")).unwrap(), b"not json at all{{{");
}

/// The binding is byte-exact: digests differing in any parameter or
/// their ordering are different operations entirely.
#[test]
fn param_binding_is_byte_exact() {
    let base = param_digest("crypto-encrypt-execute", &["in", "out", "certs"]);
    assert_ne!(base, param_digest("crypto-encrypt-execute", &["in", "out", "other"]), "param difference");
    assert_ne!(base, param_digest("crypto-encrypt-execute", &["in", "out"]), "arity difference");
    assert_ne!(base, param_digest("crypto-decrypt-execute", &["in", "out", "certs"]), "operation difference");
    assert_eq!(base, param_digest("crypto-encrypt-execute", &["in", "out", "certs"]), "deterministic");
}
