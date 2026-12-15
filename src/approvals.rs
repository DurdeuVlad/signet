//! Execute approval registry: random-nonce tokens bound byte-exactly
//! to the operation and parameter digest a human reviewed interactively.
//!
//! Honest security semantics under the documented same-user reality
//! (docs/isolated-agent-boundary.md): a same-user agent with full machine
//! access cannot be cryptographically excluded — the registry file is
//! readable in principle. What this ceremony enforces in practice:
//! execution through the agent-facing surface is impossible without a
//! human having minted an approval for EXACTLY these parameters in an
//! interactive CLI session; approvals are unguessable 256-bit random
//! nonces, expire quickly, bind exact parameters, and consume on use —
//! one approval, one execution, never a replay.

use serde::{Deserialize, Serialize};
use sha2::Digest as _;
use std::path::{Path, PathBuf};

/// Approvals live thirty minutes — long enough for a human to hand the
/// token to an agent, short enough that a leaked token decays fast.
pub const APPROVAL_TTL_SECONDS: i64 = 30 * 60;
/// Registry growth is bounded: expired entries are swept on every write
/// and the live set is capped.
pub const MAX_LIVE_APPROVALS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalError {
    /// The registry cannot be read, written or locked.
    RegistryUnavailable,
    /// No such token exists, or it is already consumed or expired.
    ApprovalInvalid,
    /// The token exists but binds a different operation or parameters —
    /// changed-source rejection, exact.
    BindingMismatch,
    /// The live-approval ceiling is saturated; minting refuses rather
    /// than growing unboundedly.
    RegistrySaturated,
}

#[derive(Serialize, Deserialize)]
struct Record {
    token: String,
    operation: String,
    param_digest: String,
    expires_epoch: i64,
    consumed: bool,
}

fn registry_file(directory: &Path) -> PathBuf {
    directory.join("execute-approvals.json")
}

fn lock_file(directory: &Path) -> PathBuf {
    directory.join("execute-approvals.lock")
}

/// Exclusive lock via create-new semantics — the same pattern the
/// identity catalog uses: the lock file existing means someone holds it.
struct RegistryLock(PathBuf);

impl RegistryLock {
    fn acquire(directory: &Path) -> Result<Self, ApprovalError> {
        std::fs::create_dir_all(directory).map_err(|_| ApprovalError::RegistryUnavailable)?;
        let path = lock_file(directory);
        for _attempt in 0..100 {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(_guard) => return Ok(Self(path)),
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(10)),
            }
        }
        Err(ApprovalError::RegistryUnavailable)
    }
}

impl Drop for RegistryLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn load(directory: &Path) -> Result<Vec<Record>, ApprovalError> {
    let path = registry_file(directory);
    let Ok(bytes) = std::fs::read(&path) else {
        return Ok(Vec::new());
    };
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_slice(&bytes).map_err(|_| ApprovalError::RegistryUnavailable)
}

fn store(directory: &Path, records: &[Record]) -> Result<(), ApprovalError> {
    let bytes = serde_json::to_vec(records).map_err(|_| ApprovalError::RegistryUnavailable)?;
    // Atomic publish through the shared no-overwrite-then-rename shape:
    // write temp, rename over — never a torn registry.
    let temp = directory.join("execute-approvals.tmp");
    std::fs::write(&temp, &bytes).map_err(|_| ApprovalError::RegistryUnavailable)?;
    std::fs::rename(&temp, registry_file(directory)).map_err(|_| ApprovalError::RegistryUnavailable)
}

/// 256 bits of platform randomness as lowercase hex — the token shape.
/// Deliberately NOT the identity-catalog random_id: approval tokens are
/// bearer capabilities, not identity handles, and never carry prefixes.
#[cfg(windows)]
fn random_token() -> Result<String, ApprovalError> {
    use windows_sys::Win32::Security::Cryptography::{
        BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
    };
    let mut bytes = [0u8; 32];
    let status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            bytes.as_mut_ptr(),
            bytes.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status != 0 {
        return Err(ApprovalError::RegistryUnavailable);
    }
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// The digest binding an approval to exactly one operation invocation:
/// sha256 over a canonical pipe-joined shape — operation, then every
/// parameter in declaration order, each already exact (paths canonicalized
/// textually as presented, digests lowercase hex). The ceremony never
/// compares loosely: any byte of difference is a different operation.
/// Canonical string form of a not-yet-existing write destination for
/// approval binding: parent canonicalized, final component reattached,
/// verbatim prefix stripped, separators normalized. Both the CLI mint
/// and any consuming surface MUST use this — a path that spells the
/// same destination differently must bind identically, and a path
/// that resolves differently must never bind equally.
pub fn canonical_destination_string(path: &Path) -> Option<String> {
    let parent = path.parent()?;
    let file_name = path.file_name()?;
    let canonical = parent.canonicalize().ok()?;
    let joined = canonical.join(file_name);
    let mut text = joined.to_string_lossy().replace('\\', "/");
    if let Some(stripped) = text.strip_prefix("//?/") {
        text = stripped.to_string();
    }
    Some(text)
}

pub fn param_digest(operation: &str, parameters: &[&str]) -> String {
    let mut hasher = sha2::Sha256::new();
    hasher.update(operation.as_bytes());
    for parameter in parameters {
        hasher.update(b"|");
        hasher.update(parameter.as_bytes());
    }
    format!("{:x}", hasher.finalize())
}

/// Mint an approval for exactly `operation` + `param_digest`, returning
/// the random token the human hands to the agent. The token is 256 bits
/// of platform randomness — unguessable, uncomputable from the parameters.
pub fn mint(
    directory: &Path,
    operation: &str,
    digest: &str,
    now_epoch: i64,
) -> Result<String, ApprovalError> {
    let _lock = RegistryLock::acquire(directory)?;
    let mut records = load(directory)?;
    records.retain(|r| !r.consumed && r.expires_epoch > now_epoch);
    if records.len() >= MAX_LIVE_APPROVALS {
        return Err(ApprovalError::RegistrySaturated);
    }
    let token = random_token()?;
    records.push(Record {
        token: token.clone(),
        operation: operation.to_string(),
        param_digest: digest.to_string(),
        expires_epoch: now_epoch + APPROVAL_TTL_SECONDS,
        consumed: false,
    });
    store(directory, &records)?;
    Ok(token)
}

/// Consume an approval: the token must exist, be unconsumed, unexpired
/// and bound to exactly this operation and parameter digest. Every
/// rejection happens before any execution; consumption is atomic with
/// the verification — one approval delegates exactly once.
pub fn consume(
    directory: &Path,
    token: &str,
    operation: &str,
    digest: &str,
    now_epoch: i64,
) -> Result<(), ApprovalError> {
    let _lock = RegistryLock::acquire(directory)?;
    let mut records = load(directory)?;
    let Some(record) = records.iter_mut().find(|r| r.token == token) else {
        return Err(ApprovalError::ApprovalInvalid);
    };
    if record.consumed || record.expires_epoch <= now_epoch {
        return Err(ApprovalError::ApprovalInvalid);
    }
    if record.operation != operation || record.param_digest != digest {
        return Err(ApprovalError::BindingMismatch);
    }
    record.consumed = true;
    store(directory, &records)
}

#[cfg(test)]
pub fn registry_dir() -> PathBuf {
    std::env::temp_dir().join("signet-test-approvals")
}
