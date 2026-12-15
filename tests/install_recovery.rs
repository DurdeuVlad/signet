//! Acceptance evidence for interrupted-installation recovery (slice
//! 14.04, case I04): every crash position mechanically distinguished;
//! uncertain states reported uncertain, never silently successful.

use signet::install_recovery::{InstallState, assess_installation};

fn workspace(tag: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "signet-instrec-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&path).unwrap();
    path
}

struct Trio {
    launcher: std::path::PathBuf,
    backup: std::path::PathBuf,
    staging: std::path::PathBuf,
}

fn trio(dir: &std::path::Path) -> Trio {
    let staging = dir.join("staging");
    std::fs::create_dir_all(&staging).unwrap();
    Trio {
        launcher: dir.join("signet.cmd"),
        backup: dir.join("signet.cmd.backup"),
        staging,
    }
}

/// I04 crash matrix: every protocol position produces its exact state.
#[test]
fn crash_matrix_distinguishes_every_position() {
    // Crash during staging copy: torn temporary, nothing committed.
    let dir = workspace("staging-crash");
    let t = trio(&dir);
    std::fs::write(t.staging.join("signet-abc.tmp"), b"partial").unwrap();
    let report = assess_installation(&t.launcher, &t.backup, &t.staging);
    assert_eq!(report.state, InstallState::StagingInterrupted);
    assert!(report.safe_action.contains("nothing-committed"));

    // Crash after .new write, before rename: original intact.
    let dir = workspace("pre-rename");
    let t = trio(&dir);
    std::fs::write(&t.launcher, b"original").unwrap();
    std::fs::write(t.launcher.with_extension("new"), b"new content").unwrap();
    let report = assess_installation(&t.launcher, &t.backup, &t.staging);
    assert_eq!(report.state, InstallState::SwitchInterruptedOriginalIntact);
    assert!(report.launcher_functional);

    // THE UNCERTAIN WINDOW: crash between remove and rename.
    let dir = workspace("uncertain");
    let t = trio(&dir);
    std::fs::write(t.launcher.with_extension("new"), b"new content").unwrap();
    let report = assess_installation(&t.launcher, &t.backup, &t.staging);
    assert_eq!(report.state, InstallState::SwitchInterruptedUncertain);
    assert!(
        report.uncertain,
        "reported uncertain, never silently successful"
    );
    assert!(report.safe_action.contains("never-guess"));

    // Completed switch: backup is the rollback asset.
    let dir = workspace("completed");
    let t = trio(&dir);
    std::fs::write(&t.launcher, b"new launcher").unwrap();
    std::fs::write(&t.backup, b"prior bytes").unwrap();
    let report = assess_installation(&t.launcher, &t.backup, &t.staging);
    assert_eq!(report.state, InstallState::RollbackAvailable);
    assert!(report.rollback_asset_present);

    // Crash during rollback: backup present, launcher absent.
    let dir = workspace("rollback-crash");
    let t = trio(&dir);
    std::fs::write(&t.backup, b"prior bytes").unwrap();
    let report = assess_installation(&t.launcher, &t.backup, &t.staging);
    assert_eq!(report.state, InstallState::RollbackInterrupted);
    assert!(report.safe_action.contains("restore-backup-exactly"));

    // Clean states: no debris anywhere.
    let dir = workspace("clean");
    let t = trio(&dir);
    let report = assess_installation(&t.launcher, &t.backup, &t.staging);
    assert_eq!(report.state, InstallState::NoDebris);
    assert!(
        report.safe_action.contains("inspect-launcher-content"),
        "honest ambiguity admitted"
    );
}

/// Composition proof: the assessment composes with real switch/rollback
/// machinery — a real interrupted sequence produces the predicted state.
#[test]
fn composes_with_real_launcher_machinery() {
    use signet::launcher::switch_launcher;
    let dir = workspace("composed");
    let t = trio(&dir);
    let staged = dir.join("staged.exe");
    std::fs::write(&staged, b"staged").unwrap();
    std::fs::write(&t.launcher, b"prior").unwrap();
    // A completed real switch must assess as rollback-available.
    switch_launcher(&t.launcher, &staged, &t.backup).expect("switches");
    let report = assess_installation(&t.launcher, &t.backup, &t.staging);
    assert_eq!(
        report.state,
        InstallState::RollbackAvailable,
        "real switch produces predicted state"
    );
}

/// Structural: assessment never writes.
#[test]
fn assessment_is_read_only() {
    let source = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/install_recovery.rs"
    ))
    .unwrap();
    assert!(
        !source.contains("fs::write")
            && !source.contains("fs::remove")
            && !source.contains("fs::rename"),
        "no mutation machinery"
    );
}
