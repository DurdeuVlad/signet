//! Interrupted-installation recovery (slice 14.04): every position in
//! the stage → switch pipeline where a crash can occur leaves
//! mechanically distinguishable evidence. Recovery reports the exact
//! state and what is safely recoverable — uncertain states are
//! reported as uncertain, never silently declared success (case I04).

use serde::Serialize;

/// Installation interruption states — each corresponds to a crash
/// position in the protocol, each mechanically distinguishable.
#[derive(Clone, Copy, Debug, Serialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum InstallState {
    /// No debris anywhere — either nothing started or everything
    /// completed cleanly. Indistinguishable by design and honest about
    /// it: the launcher content decides which.
    NoDebris,
    /// Staging temporary stranded: crash during copy before rename.
    /// Nothing committed at the final staged name — safe to restart.
    StagingInterrupted,
    /// Launcher `.new` temporary stranded WITH original launcher
    /// present: crash after write-before-rename; original intact.
    SwitchInterruptedOriginalIntact,
    /// Launcher `.new` temporary stranded WITHOUT original launcher:
    /// the uncertain state — crash window between remove and rename.
    /// The backup exists and is the recovery path; state is reported
    /// uncertain, never guessed.
    SwitchInterruptedUncertain,
    /// Backup present with launcher present: a switch completed; the
    /// backup is the rollback asset, not debris.
    RollbackAvailable,
    /// Backup present WITHOUT launcher: crash during rollback itself.
    /// The backup bytes are the exact prior state — recoverable by
    /// restoration, reported as the only safe action.
    RollbackInterrupted,
}

#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct InstallRecoveryReport {
    pub state: InstallState,
    /// Human-actionable honest guidance — never self-executing.
    pub safe_action: &'static str,
    pub launcher_functional: bool,
    pub rollback_asset_present: bool,
    pub uncertain: bool,
}

/// Assess an installation directory trio: the launcher path, its
/// backup path, and the staging directory. Pure read-only analysis.
pub fn assess_installation(
    launcher: &std::path::Path,
    backup: &std::path::Path,
    staging_dir: &std::path::Path,
) -> InstallRecoveryReport {
    let launcher_exists = launcher.exists();
    let backup_exists = backup.exists();
    let new_temp = launcher.with_extension("new").exists();
    let rollback_temp = launcher.with_extension("rollback-tmp").exists();
    let staging_debris = std::fs::read_dir(staging_dir)
        .map(|entries| {
            entries
                .filter_map(|e| e.ok())
                .any(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        })
        .unwrap_or(false);
    let (state, safe_action, uncertain) = if rollback_temp || (backup_exists && !launcher_exists) {
        (
            InstallState::RollbackInterrupted,
            "restore-backup-exactly-then-investigate",
            false,
        )
    } else if new_temp && launcher_exists {
        (
            InstallState::SwitchInterruptedOriginalIntact,
            "original-intact-remove-debris-or-retry",
            false,
        )
    } else if new_temp && !launcher_exists {
        (
            InstallState::SwitchInterruptedUncertain,
            "uncertain-window-restore-from-backup-if-present-never-guess",
            true,
        )
    } else if backup_exists && launcher_exists {
        (
            InstallState::RollbackAvailable,
            "rollback-available-not-debris",
            false,
        )
    } else if staging_debris {
        (
            InstallState::StagingInterrupted,
            "nothing-committed-safe-to-remove-debris-and-restart",
            false,
        )
    } else {
        (
            InstallState::NoDebris,
            "inspect-launcher-content-to-distinguish-clean-states",
            false,
        )
    };
    InstallRecoveryReport {
        state,
        safe_action,
        launcher_functional: launcher_exists,
        rollback_asset_present: backup_exists,
        uncertain,
    }
}
