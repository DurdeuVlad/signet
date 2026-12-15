//! Release staging (slice 14.02): copy a verified candidate into the
//! staging area with byte-exact verification after the copy. Staging
//! never overwrites, never executes, and reports exactly what happened.
//! The copy is verified because a copy that lies about its content is
//! worse than no copy — installation of corrupt bytes is the failure
//! this machinery exists to prevent.

use serde::Serialize;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StagingError {
    CandidateUnreadable,
    /// Staging target already exists — collisions never silently
    /// overwrite. The caller must remove or choose deliberately.
    TargetOccupied,
    /// Copy succeeded but verification failed — the staged bytes do not
    /// match the candidate. The staged artifact is removed and the
    /// failure is honest: nothing is staged.
    VerificationFailed,
    Io,
}

impl StagingError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::CandidateUnreadable => "staging-candidate-unreadable",
            Self::TargetOccupied => "staging-target-occupied-never-overwrite",
            Self::VerificationFailed => "staging-verification-failed-removed",
            Self::Io => "staging-io-failure",
        }
    }
}

#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct StagingReceipt {
    pub candidate_sha256: String,
    pub staged_path: String,
    pub staged_len: u64,
    /// Verification is the receipt's foundation: the staged bytes were
    /// re-read and re-hashed after copying, and matched exactly.
    pub verified_after_copy: bool,
    pub overwrote_anything: bool,
    pub executed_candidate: bool,
}

fn sha256_file(path: &Path) -> Result<String, StagingError> {
    use sha2::Digest as _;
    use std::io::Read as _;
    let mut file = std::fs::File::open(path).map_err(|_| StagingError::Io)?;
    let mut hasher = sha2::Sha256::new();
    let mut buffer = [0u8; 65536];
    let mut total = 0u64;
    loop {
        let read = file.read(&mut buffer).map_err(|_| StagingError::Io)?;
        if read == 0 {
            break;
        }
        total += read as u64;
        if total > 512 * 1024 * 1024 {
            return Err(StagingError::Io);
        }
        hasher.update(&buffer[..read]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

/// Stage a candidate binary into the staging directory under a
/// content-named file. Returns the receipt only after verification.
pub fn stage_binary(candidate: &Path, staging_dir: &Path) -> Result<StagingReceipt, StagingError> {
    let candidate_hash = sha256_file(candidate).map_err(|_| StagingError::CandidateUnreadable)?;
    std::fs::create_dir_all(staging_dir).map_err(|_| StagingError::Io)?;
    // Content-named staging target: the name IS the hash, so collision
    // with different content is impossible; collision with identical
    // content is idempotent but still reported as occupied — never
    // silently overwritten.
    let target: PathBuf = staging_dir.join(format!("signet-{candidate_hash}.exe"));
    if target.exists() {
        return Err(StagingError::TargetOccupied);
    }
    // Copy through a temporary in the same directory, then rename:
    // interruption never leaves a partial file at the final name.
    let temporary = staging_dir.join(format!("signet-{candidate_hash}.tmp"));
    std::fs::copy(candidate, &temporary).map_err(|_| {
        let _ = std::fs::remove_file(&temporary);
        StagingError::Io
    })?;
    // Verify BEFORE publication: the temporary bytes must hash-match.
    let staged_hash = sha256_file(&temporary)?;
    if staged_hash != candidate_hash {
        let _ = std::fs::remove_file(&temporary);
        return Err(StagingError::VerificationFailed);
    }
    std::fs::rename(&temporary, &target).map_err(|_| {
        let _ = std::fs::remove_file(&temporary);
        StagingError::Io
    })?;
    // Verify AFTER publication: re-read the final artifact.
    let final_hash = sha256_file(&target)?;
    if final_hash != candidate_hash {
        let _ = std::fs::remove_file(&target);
        return Err(StagingError::VerificationFailed);
    }
    let len = std::fs::metadata(&target)
        .map_err(|_| StagingError::Io)?
        .len();
    Ok(StagingReceipt {
        candidate_sha256: candidate_hash,
        staged_path: target.display().to_string(),
        staged_len: len,
        verified_after_copy: true,
        overwrote_anything: false,
        executed_candidate: false,
    })
}
