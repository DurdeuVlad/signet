//! Acceptance evidence for audit configuration preview/apply (slice
//! 10.04, cases A03/A04): preview writes nothing, changes require
//! authorization bound to the reviewed state, no fabricated success.

use signet::audit_config::{AuditConfig, AuditError, apply_audit_config, preview_audit_config};

fn directory(tag: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "signet-audit-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&path).unwrap();
    path
}

fn config(enabled: bool) -> AuditConfig {
    AuditConfig {
        enabled,
        destination: "C:/audit/signet.log".into(),
        retention_days: 30,
    }
}

/// Preview reports state without writing — including the legitimate
/// absent-configuration state.
#[test]
fn preview_writes_nothing_and_reports_state() {
    let dir = directory("preview");
    let path = dir.join("audit.json");
    // Absent: first-class state, not an error.
    let preview = preview_audit_config(&path).expect("absent is a state");
    assert!(!preview.config_present);
    assert!(preview.current.is_none());
    assert!(preview.audit_optional, "audit is optional by contract");
    assert!(!preview.preview_persistent_write);
    // Present: state reported exactly.
    std::fs::write(&path, serde_json::to_string(&config(true)).unwrap()).unwrap();
    let before = std::fs::read_dir(&dir).unwrap().count();
    let preview = preview_audit_config(&path).expect("reads");
    assert!(preview.config_present);
    assert_eq!(preview.current.as_ref().unwrap().retention_days, 30);
    assert_eq!(
        std::fs::read_dir(&dir).unwrap().count(),
        before,
        "zero writes"
    );
    // Invalid content is an error — never a silent fabricated default.
    std::fs::write(&path, "not json").unwrap();
    assert_eq!(
        preview_audit_config(&path).expect_err("must fail"),
        AuditError::ConfigUnreadable
    );
}

/// A04: changes require authorization bound to the exact reviewed state;
/// a wrong digest rejects with zero write.
#[test]
fn unauthorized_and_stale_authorization_reject() {
    let dir = directory("auth");
    let path = dir.join("audit.json");
    std::fs::write(&path, serde_json::to_string(&config(false)).unwrap()).unwrap();
    let original = std::fs::read(&path).unwrap();
    // Fabricated authorization rejects.
    assert_eq!(
        apply_audit_config(&path, &config(true), "deadbeef").expect_err("must reject"),
        AuditError::AuthorizationMismatch
    );
    assert_eq!(
        std::fs::read(&path).unwrap(),
        original,
        "no write on rejection"
    );
    // Correct authorization succeeds with verified persistence.
    let preview = preview_audit_config(&path).unwrap();
    apply_audit_config(&path, &config(true), &preview.preview_sha256).expect("authorized");
    let persisted: AuditConfig =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert!(persisted.enabled, "new state persisted verifiably");
    // The SAME digest is now stale — replay cannot authorize a new change.
    assert_eq!(
        apply_audit_config(&path, &config(false), &preview.preview_sha256).expect_err("stale"),
        AuditError::AuthorizationMismatch,
        "authorization binds current state — replay rejects"
    );
}

/// A03: no secret material flows — the config carries no PIN/credential
/// fields structurally, and serialization of the preview cannot contain
/// them.
#[test]
fn no_secret_material_in_surface() {
    let dir = directory("secrets");
    let path = dir.join("audit.json");
    let preview = preview_audit_config(&path).unwrap();
    let serialized = serde_json::to_string(&preview).unwrap();
    assert!(!serialized.contains("PIN") && !serialized.contains("pin"));
    // Structural: the module never references credentials or PINs.
    let source =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/audit_config.rs"))
            .unwrap();
    assert!(!source.contains("PIN"), "no PIN in audit configuration");
    assert!(!source.contains("credential"), "no credential access");
}

/// Write verification is real: success means re-read bytes match.
#[test]
fn success_requires_verified_persistence() {
    let dir = directory("verify");
    let path = dir.join("audit.json");
    let preview = preview_audit_config(&path).unwrap();
    apply_audit_config(&path, &config(true), &preview.preview_sha256).expect("first write");
    let on_disk = std::fs::read_to_string(&path).unwrap();
    let expected = serde_json::to_string_pretty(&config(true)).unwrap();
    assert_eq!(on_disk, expected, "persisted bytes exactly as written");
    // No temporary debris remains.
    let debris = std::fs::read_dir(&dir)
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains(".tmp.")
        })
        .count();
    assert_eq!(debris, 0, "no temporary files left behind");
}
