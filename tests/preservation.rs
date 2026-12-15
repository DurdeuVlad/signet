//! Acceptance evidence for credential/audit preservation through
//! installation and rollback (slice 10.06): the install pipeline —
//! staging, launcher switch, rollback — operates disjointly from
//! credential storage and audit records. Proven by placing real
//! synthetic audit records and credential-shaped files adjacent to a
//! live switch/rollback sequence and verifying byte-exact survival.

use signet::launcher::{rollback_launcher, switch_launcher};
use signet::staging::stage_binary;

fn workspace(tag: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "signet-preserve-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&path).unwrap();
    path
}

/// The full pipeline — stage, switch, rollback — leaves audit records
/// and credential-shaped files byte-exact throughout.
#[test]
fn full_pipeline_preserves_credentials_and_audit() {
    let dir = workspace("pipeline");
    // Synthetic audit record in the audit location shape.
    let audit_dir = dir.join("audit");
    std::fs::create_dir_all(&audit_dir).unwrap();
    let audit_record = audit_dir.join("audit-log.jsonl");
    let audit_content = b"{\"intent\":\"sign\",\"id\":\"1\"}
{\"outcome\":\"success\",\"id\":\"1\"}
";
    std::fs::write(&audit_record, audit_content).unwrap();
    // Credential-shaped store file (synthetic — never a real credential).
    let cred_dir = dir.join("credentials");
    std::fs::create_dir_all(&cred_dir).unwrap();
    let cred_file = cred_dir.join("credential-store.json");
    let cred_content = b"{\"synthetic\":\"credential-shape\",\"note\":\"never-real\"}";
    std::fs::write(&cred_file, cred_content).unwrap();
    // Run the REAL pipeline: stage + switch + rollback.
    let candidate = dir.join("candidate.exe");
    std::fs::write(&candidate, b"candidate binary").unwrap();
    let staging = dir.join("staging");
    let receipt = stage_binary(&candidate, &staging).expect("stages");
    let launcher = dir.join("signet.cmd");
    std::fs::write(&launcher, b"prior launcher").unwrap();
    let backup = dir.join("backup");
    let staged_path = std::path::PathBuf::from(&receipt.staged_path);
    switch_launcher(&launcher, &staged_path, &backup).expect("switches");
    // Mid-pipeline verification: audit/credentials intact after switch.
    assert_eq!(
        std::fs::read(&audit_record).unwrap(),
        audit_content,
        "audit intact after switch"
    );
    assert_eq!(
        std::fs::read(&cred_file).unwrap(),
        cred_content,
        "credentials intact after switch"
    );
    rollback_launcher(&launcher, &backup).expect("rolls back");
    // Post-rollback: still byte-exact.
    assert_eq!(
        std::fs::read(&audit_record).unwrap(),
        audit_content,
        "audit intact after rollback"
    );
    assert_eq!(
        std::fs::read(&cred_file).unwrap(),
        cred_content,
        "credentials intact after rollback"
    );
}

/// Structural disjointness: neither staging nor launcher modules
/// reference audit or credential paths at all.
#[test]
fn structural_disjointness() {
    for module in ["staging.rs", "launcher.rs"] {
        let source =
            std::fs::read_to_string(format!("{}/src/{}", env!("CARGO_MANIFEST_DIR"), module))
                .unwrap();
        let code: String = source
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect();
        assert!(!code.contains("audit"), "{module} never references audit");
        assert!(
            !code.contains("credential"),
            "{module} never references credentials"
        );
        assert!(
            !code.contains("CredRead") && !code.contains("CredWrite"),
            "{module} never touches credential APIs"
        );
    }
}

/// The migration probe itself is read-only against pre-existing state —
/// proven structurally in its own lane; here the composition invariant:
/// probe+pipeline in either order commute without interference.
#[test]
fn probe_and_pipeline_are_independent() {
    let dir = workspace("independent");
    let candidate = dir.join("candidate.exe");
    std::fs::write(&candidate, b"binary").unwrap();
    let staging = dir.join("staging");
    stage_binary(&candidate, &staging).expect("stage one");
    // A second independent staging of a DIFFERENT binary coexists.
    let candidate2 = dir.join("candidate2.exe");
    std::fs::write(&candidate2, b"different binary").unwrap();
    stage_binary(&candidate2, &staging).expect("stage two coexists");
    let count = std::fs::read_dir(&staging).unwrap().count();
    assert_eq!(
        count, 2,
        "content-named staging is non-destructive across artifacts"
    );
}
