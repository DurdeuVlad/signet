//! Acceptance evidence for release staging (slice 14.02, I01/I03):
//! verified copies, collision protection, honest failure.

use signet::staging::{StagingError, stage_binary};

fn workspace(tag: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "signet-staging-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&path).unwrap();
    path
}

/// Staging copies byte-exact and the receipt proves verification.
#[test]
fn staging_verifies_byte_exact_copy() {
    let dir = workspace("basic");
    let content: Vec<u8> = (0u32..100_000).map(|i| (i * 7 + 13) as u8).collect();
    let candidate = dir.join("candidate.exe");
    std::fs::write(&candidate, &content).unwrap();
    let staging = dir.join("staging");
    let receipt = stage_binary(&candidate, &staging).expect("stages");
    assert!(
        receipt.verified_after_copy,
        "verification is the foundation"
    );
    assert!(!receipt.overwrote_anything);
    assert!(!receipt.executed_candidate);
    // The staged bytes are byte-exact — independent verification.
    let staged = std::fs::read(&receipt.staged_path).unwrap();
    assert_eq!(staged, content, "byte-exact copy");
    // Content-named: the path carries the hash.
    assert!(
        receipt
            .staged_path
            .contains(&receipt.candidate_sha256[..32])
    );
    // No temporary debris.
    let debris: Vec<_> = std::fs::read_dir(&staging)
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".tmp")
        })
        .collect();
    assert!(debris.is_empty(), "no torn temporaries");
}

/// Occupied targets reject — never overwritten, even identical content.
#[test]
fn occupied_target_rejects_without_overwrite() {
    let dir = workspace("occupied");
    let candidate = dir.join("candidate.exe");
    std::fs::write(&candidate, b"content bytes").unwrap();
    let staging = dir.join("staging");
    let first = stage_binary(&candidate, &staging).expect("first stages");
    let before = std::fs::read(&first.staged_path).unwrap();
    assert_eq!(
        stage_binary(&candidate, &staging).expect_err("must reject"),
        StagingError::TargetOccupied
    );
    assert_eq!(
        std::fs::read(&first.staged_path).unwrap(),
        before,
        "never overwritten"
    );
}

/// Missing candidate is its own error; nothing appears in staging.
#[test]
fn missing_candidate_stages_nothing() {
    let dir = workspace("missing");
    let staging = dir.join("staging");
    std::fs::create_dir_all(&staging).unwrap();
    assert_eq!(
        stage_binary(&dir.join("nonexistent.exe"), &staging).expect_err("unreadable"),
        StagingError::CandidateUnreadable
    );
    assert_eq!(
        std::fs::read_dir(&staging).unwrap().count(),
        0,
        "zero artifacts"
    );
}

/// Structural: staging never executes the candidate.
#[test]
fn no_execution_machinery() {
    let source =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/staging.rs")).unwrap();
    assert!(!source.contains("Command"), "no process execution");
}
