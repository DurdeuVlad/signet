//! Acceptance evidence for installation preview (slice 14.01, cases
//! I01/I03/I05): candidate version/checksum/paths/collisions/PATH
//! effects and rollback shown — with zero writes, zero execution.

use signet::install_preview::{InstallPreviewError, PathState, preview_install};

fn workspace(tag: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "signet-install-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&path).unwrap();
    path
}

fn fake_binary(dir: &std::path::Path) -> std::path::PathBuf {
    let path = dir.join("candidate.exe");
    // Not a real PE — preview analyzes bytes regardless; honesty is in
    // reporting unknown version rather than fabricating.
    std::fs::write(&path, b"synthetic candidate binary bytes").unwrap();
    path
}

/// Preview reports hash/length/targets and never writes or executes.
#[test]
fn preview_reports_facts_without_side_effects() {
    let dir = workspace("basic");
    let candidate = fake_binary(&dir);
    let target = dir.join("bin").join("signet.exe");
    let before = std::fs::read_dir(&dir).unwrap().count();
    let preview = preview_install(&candidate, None, &[target], &dir).expect("previews");
    use sha2::Digest as _;
    let bytes = std::fs::read(&candidate).unwrap();
    assert_eq!(
        preview.candidate_sha256,
        format!("{:x}", sha2::Sha256::digest(&bytes))
    );
    assert_eq!(preview.candidate_len, bytes.len() as u64);
    assert!(!preview.preview_persistent_write);
    assert!(
        !preview.preview_executed_candidate,
        "preview never runs the candidate"
    );
    assert_eq!(
        std::fs::read_dir(&dir).unwrap().count(),
        before,
        "zero writes"
    );
    // Non-real-PE honestly reports unknown version — never fabricated.
    assert_eq!(preview.candidate_version, "unknown");
}

/// I03: hash mismatch aborts before anything — the exact-abort shape.
#[test]
fn hash_mismatch_aborts() {
    let dir = workspace("hash");
    let candidate = fake_binary(&dir);
    let wrong = "00".repeat(32);
    assert_eq!(
        preview_install(&candidate, Some(&wrong), &[], &dir).expect_err("must abort"),
        InstallPreviewError::CandidateHashMismatch
    );
    // Correct hash passes.
    use sha2::Digest as _;
    let bytes = std::fs::read(&candidate).unwrap();
    let correct = format!("{:x}", sha2::Sha256::digest(&bytes));
    assert!(preview_install(&candidate, Some(&correct), &[], &dir).is_ok());
    // Missing candidate is its own error.
    assert_eq!(
        preview_install(&dir.join("missing.exe"), None, &[], &dir).expect_err("unreadable"),
        InstallPreviewError::CandidateUnreadable
    );
}

/// I05: collision states reported per target — occupied blocks,
/// free/parent-missing distinguished.
#[test]
fn collision_states_are_exact() {
    let dir = workspace("collision");
    let candidate = fake_binary(&dir);
    let occupied = dir.join("occupied.exe");
    std::fs::write(&occupied, b"precious existing file").unwrap();
    let free = dir.join("free.exe");
    let orphan = dir.join("no-parent").join("orphan.exe");
    let preview = preview_install(
        &candidate,
        None,
        &[occupied.clone(), free.clone(), orphan.clone()],
        &dir,
    )
    .expect("previews");
    assert_eq!(preview.targets[0].state, PathState::Occupied);
    assert_eq!(preview.targets[1].state, PathState::Free);
    assert_eq!(preview.targets[2].state, PathState::ParentMissing);
    // Occupied targets block — and are never overwritten by preview.
    assert_eq!(preview.blocking_collisions.len(), 1);
    assert_eq!(std::fs::read(&occupied).unwrap(), b"precious existing file");
    // Rollback honesty: occupied means prior-launcher restoration shape.
    assert!(preview.rollback_target.contains("restores-prior-launcher"));
}

/// Fresh positions honestly report nothing-to-restore.
#[test]
fn fresh_install_rollback_is_honest() {
    let dir = workspace("fresh");
    let candidate = fake_binary(&dir);
    let free = dir.join("fresh.exe");
    let preview = preview_install(&candidate, None, &[free], &dir).expect("previews");
    assert!(preview.rollback_target.contains("nothing-to-restore"));
}

/// PATH analysis: entries scanned count is positive on any real system;
/// structural no-write proof.
#[test]
fn path_analysis_and_structure() {
    let dir = workspace("path");
    let candidate = fake_binary(&dir);
    let preview = preview_install(&candidate, None, &[], &dir).expect("previews");
    assert!(preview.path_entries_scanned > 0, "real PATH scanned");
    let source = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/install_preview.rs"
    ))
    .unwrap();
    assert!(
        !source.contains("fs::write") && !source.contains("fs::create"),
        "no write machinery"
    );
    assert!(!source.contains("Command"), "no execution machinery");
}
