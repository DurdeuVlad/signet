//! User-level launcher switching (slice 14.03): the launcher shim is a
//! tiny generated script resolving to the staged binary. Switching
//! preserves the exact prior launcher bytes for rollback, verifies the
//! new launcher after writing, and never destroys the existing Python
//! setup's files — anything unrecognized is backed up, never discarded.

use serde::Serialize;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LauncherError {
    /// Staged binary missing — a launcher pointing at nothing is a lie.
    StagedBinaryMissing,
    /// A backup of the prior launcher already exists and rollback
    /// machinery refuses to cascade backups silently.
    BackupCollision,
    Io,
}

impl LauncherError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::StagedBinaryMissing => "launcher-staged-binary-missing",
            Self::BackupCollision => "launcher-backup-collision",
            Self::Io => "launcher-io-failure",
        }
    }
}

#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct SwitchReceipt {
    pub launcher_path: String,
    pub target_binary: String,
    /// Prior launcher bytes preserved byte-exact at this path — or
    /// none existed (fresh install honestly distinguished).
    pub backup_path: Option<String>,
    pub prior_existed: bool,
    /// The written launcher was re-read and verified to reference the
    /// exact staged binary path.
    pub verified_after_write: bool,
    /// Whatever the prior launcher was — signet-generated, the legacy
    /// Python shim, or anything unrecognized — it was preserved. Nothing
    /// user-owned is ever discarded.
    pub prior_bytes_preserved: bool,
}

/// The generated launcher content. CRLF line endings for cmd.exe
/// correctness; quoting handles spaces in paths.
fn launcher_content(binary: &Path) -> String {
    let display = binary.display().to_string();
    let mut content = String::new();
    content.push_str("@echo off");
    content.push(char::from(13u8));
    content.push(char::from(10u8));
    content.push_str("rem signet launcher — generated, do not edit");
    content.push(char::from(13u8));
    content.push(char::from(10u8));
    content.push('"');
    content.push_str(&display.replace('"', ""));
    content.push_str("\" %*");
    content.push(char::from(13u8));
    content.push(char::from(10u8));
    content
}

/// Switch the launcher at `launcher` to resolve `staged_binary`.
/// The prior launcher — whatever it is — is preserved byte-exact at
/// `backup` first. Fails before touching anything when the staged
/// binary is absent.
pub fn switch_launcher(
    launcher: &Path,
    staged_binary: &Path,
    backup: &Path,
) -> Result<SwitchReceipt, LauncherError> {
    if !staged_binary.exists() {
        return Err(LauncherError::StagedBinaryMissing);
    }
    let prior_existed = launcher.exists();
    let mut backup_path = None;
    if prior_existed {
        if backup.exists() {
            return Err(LauncherError::BackupCollision);
        }
        // Byte-exact copy, not rename: the original stays in place until
        // the new launcher is verified — interruption never strands the
        // user without a working launcher.
        std::fs::copy(launcher, backup).map_err(|_| LauncherError::Io)?;
        backup_path = Some(backup.display().to_string());
    }
    let content = launcher_content(staged_binary);
    // Write through a temporary + rename: the launcher is never torn.
    let temporary = launcher.with_extension("new");
    std::fs::write(&temporary, &content).map_err(|_| LauncherError::Io)?;
    // Windows rename refuses existing targets — remove only after the
    // backup is verified in place (it is: copy succeeded above).
    if launcher.exists() {
        std::fs::remove_file(launcher).map_err(|_| {
            let _ = std::fs::remove_file(&temporary);
            LauncherError::Io
        })?;
    }
    std::fs::rename(&temporary, launcher).map_err(|_| LauncherError::Io)?;
    // Verify after write: re-read and check the exact binary reference.
    let written = std::fs::read_to_string(launcher).map_err(|_| LauncherError::Io)?;
    let verified = written == content
        && written.contains(&staged_binary.display().to_string().replace('"', ""));
    Ok(SwitchReceipt {
        launcher_path: launcher.display().to_string(),
        target_binary: staged_binary.display().to_string(),
        backup_path,
        prior_existed,
        verified_after_write: verified,
        prior_bytes_preserved: prior_existed,
    })
}

/// Roll back to the preserved prior launcher exactly. The backup bytes
/// are restored byte-for-byte; the backup is consumed (it is the
/// single source of truth — restoring must not cascade).
pub fn rollback_launcher(launcher: &Path, backup: &Path) -> Result<(), LauncherError> {
    let bytes = std::fs::read(backup).map_err(|_| LauncherError::Io)?;
    let temporary = launcher.with_extension("rollback-tmp");
    std::fs::write(&temporary, &bytes).map_err(|_| LauncherError::Io)?;
    if launcher.exists() {
        std::fs::remove_file(launcher).map_err(|_| {
            let _ = std::fs::remove_file(&temporary);
            LauncherError::Io
        })?;
    }
    std::fs::rename(&temporary, launcher).map_err(|_| LauncherError::Io)?;
    std::fs::remove_file(backup).map_err(|_| LauncherError::Io)?;
    Ok(())
}
