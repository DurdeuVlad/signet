//! Acceptance evidence for catalog recovery (slice 15.05): crash states
//! mechanically distinguished, recovery proposals never self-executing.

use signet::catalog_recovery::{CatalogState, assess_recovery};

fn workspace(tag: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "signet-catrec-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&path).unwrap();
    path
}

fn valid_catalog(dir: &std::path::Path) {
    std::fs::write(
        dir.join("identity-catalog.json"),
        br#"{"schema_version":"signet.identity-catalog.v1","identities":[{"id":"a1","name":"Test"}]}"#,
    )
    .unwrap();
}

/// The full interruption matrix: every crash position maps to exactly
/// one mechanically distinguishable state.
#[test]
fn crash_positions_are_mechanically_distinguishable() {
    // Intact: valid catalog, no debris.
    let dir = workspace("intact");
    valid_catalog(&dir);
    let report = assess_recovery(&dir);
    assert_eq!(report.state, CatalogState::Intact);
    assert_eq!(report.entries_recoverable, 1);
    assert!(!report.debris_present);

    // Absent: nothing at all.
    let dir = workspace("absent");
    let report = assess_recovery(&dir);
    assert_eq!(report.state, CatalogState::Absent);
    assert_eq!(report.entries_recoverable, 0);

    // Crash after commit, before temp cleanup: catalog authoritative.
    let dir = workspace("after-commit");
    valid_catalog(&dir);
    std::fs::write(dir.join("identity-catalog.tmp"), b"partial write bytes").unwrap();
    let report = assess_recovery(&dir);
    assert_eq!(report.state, CatalogState::InterruptedCatalogIntact);
    assert_eq!(report.entries_recoverable, 1, "committed catalog wins");
    assert!(report.debris_present);
    assert!(
        report.safe_action.contains("proposed"),
        "debris removal proposed, never silent"
    );

    // Crash mid-write before rename: nothing committed.
    let dir = workspace("mid-write");
    std::fs::write(dir.join("identity-catalog.tmp"), b"partial write bytes").unwrap();
    let report = assess_recovery(&dir);
    assert_eq!(report.state, CatalogState::InterruptedNothingCommitted);
    assert_eq!(
        report.entries_recoverable, 0,
        "no partial recovery invention"
    );
    assert!(report.safe_action.contains("nothing-committed"));

    // Corrupt catalog: fail closed, never auto-delete user data.
    let dir = workspace("corrupt");
    std::fs::write(dir.join("identity-catalog.json"), b"{{{ not json").unwrap();
    let report = assess_recovery(&dir);
    assert_eq!(report.state, CatalogState::Corrupt);
    assert!(report.safe_action.contains("never-auto-delete"));
    assert!(report.safe_action.contains("fail-closed"));
}

/// Assessment is read-only: no writes regardless of state.
#[test]
fn assessment_never_writes() {
    let dir = workspace("readonly");
    valid_catalog(&dir);
    std::fs::write(dir.join("identity-catalog.tmp"), b"debris").unwrap();
    let before: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assess_recovery(&dir);
    assess_recovery(&dir);
    let after: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(before.len(), after.len(), "zero filesystem mutation");
    // Debris still present — proposals never self-execute.
    assert!(dir.join("identity-catalog.tmp").exists());
    let source = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/catalog_recovery.rs"
    ))
    .unwrap();
    assert!(
        !source.contains("fs::write") && !source.contains("fs::remove"),
        "no write machinery"
    );
}
