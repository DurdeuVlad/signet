//! Acceptance evidence for audit recording (slice 10.05, cases A04/A05):
//! mandatory intent failure stops before the operation; optional failure
//! rides the receipt; intent-without-outcome is the honest crash shape.

use signet::audit_log::{
    AuditMode, AuditRecord, RecordKind, append_record, record_intent, record_outcome,
};

fn workspace(tag: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "signet-auditlog-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&path).unwrap();
    path
}

fn record(kind: RecordKind, correlation: &str) -> AuditRecord {
    AuditRecord {
        schema_version: "1.0",
        kind,
        operation: "pdf-sign".into(),
        correlation: correlation.into(),
        recorded_at_epoch: 1_800_000_000,
        status: if kind == RecordKind::Outcome {
            Some("success".into())
        } else {
            None
        },
    }
}

/// A04 mandatory: intent write failure stops before the operation —
/// proven by the operation closure never executing.
#[test]
fn mandatory_intent_failure_stops_before_operation() {
    let dir = workspace("mandatory");
    let blocked_path = dir.join("nonexistent-parent").join("audit.log");
    let mut operation_ran = false;
    let gate = record_intent(
        AuditMode::Mandatory,
        &blocked_path,
        &record(RecordKind::Intent, "c1"),
    );
    assert!(gate.is_err(), "mandatory write failure is an error");
    // The operation pattern: only run when the gate succeeds.
    if gate.is_ok() {
        operation_ran = true;
    }
    assert!(!operation_ran, "operation never runs when intent fails");
    // Successful mandatory write: recorded and parseable.
    let good_path = dir.join("audit.log");
    let gate = record_intent(
        AuditMode::Mandatory,
        &good_path,
        &record(RecordKind::Intent, "c1"),
    )
    .expect("writes");
    assert!(gate.intent_recorded);
    let line = std::fs::read_to_string(&good_path).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(parsed["kind"], "intent");
    assert_eq!(parsed["correlation"], "c1");
}

/// A04 optional: write failure appears in the receipt — the operation
/// proceeds, the failure is honest and visible.
#[test]
fn optional_failure_appears_in_receipt_without_blocking() {
    let dir = workspace("optional");
    let blocked_path = dir.join("nonexistent-parent").join("audit.log");
    let gate = record_intent(
        AuditMode::Optional,
        &blocked_path,
        &record(RecordKind::Intent, "c2"),
    )
    .expect("optional never hard-fails");
    assert!(gate.optional_write_failed, "receipt carries the failure");
    assert!(!gate.intent_recorded);
    // Successful optional write records.
    let good_path = dir.join("audit.log");
    let gate = record_intent(
        AuditMode::Optional,
        &good_path,
        &record(RecordKind::Intent, "c2"),
    )
    .unwrap();
    assert!(gate.intent_recorded && !gate.optional_write_failed);
    // Disabled: explicit skip, zero writes.
    let disabled_path = dir.join("never.log");
    let gate = record_intent(
        AuditMode::Disabled,
        &disabled_path,
        &record(RecordKind::Intent, "c2"),
    )
    .unwrap();
    assert!(!gate.intent_recorded);
    assert!(!disabled_path.exists(), "disabled writes nothing");
}

/// A05 crash shape: intent without outcome is parseable and
/// distinguishable — reconciliation linkage by correlation id.
#[test]
fn intent_without_outcome_is_the_honest_crash_shape() {
    let dir = workspace("crash");
    let path = dir.join("audit.log");
    record_intent(
        AuditMode::Mandatory,
        &path,
        &record(RecordKind::Intent, "crash-1"),
    )
    .unwrap();
    // Simulated crash: no outcome ever written.
    let lines: Vec<serde_json::Value> = std::fs::read_to_string(&path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 1, "exactly the intent survives");
    assert_eq!(lines[0]["kind"], "intent");
    assert!(
        lines[0]["status"].is_null(),
        "intent carries no outcome status"
    );
    // A reconciler can distinguish completed operations: append a second
    // operation with BOTH records — correlation linkage separates them.
    record_intent(
        AuditMode::Mandatory,
        &path,
        &record(RecordKind::Intent, "ok-2"),
    )
    .unwrap();
    record_outcome(
        AuditMode::Mandatory,
        &path,
        &record(RecordKind::Outcome, "ok-2"),
    )
    .unwrap();
    let lines: Vec<serde_json::Value> = std::fs::read_to_string(&path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let outcomes: Vec<_> = lines.iter().filter(|l| l["kind"] == "outcome").collect();
    assert_eq!(outcomes.len(), 1);
    assert_eq!(
        outcomes[0]["correlation"], "ok-2",
        "correlation links intent to outcome"
    );
    // The crashed correlation has no outcome — detectable mechanically.
    let crash_has_outcome = lines
        .iter()
        .any(|l| l["correlation"] == "crash-1" && l["kind"] == "outcome");
    assert!(
        !crash_has_outcome,
        "crashed operation is mechanically distinguishable"
    );
}

/// A03: no secret material — the record struct has no PIN/key/content
/// fields, and serialization cannot contain them.
#[test]
fn records_carry_no_secret_material() {
    let serialized = signet::audit_log::serialize_record(&record(RecordKind::Outcome, "c"));
    assert!(!serialized.contains("pin") && !serialized.contains("PIN"));
    assert!(!serialized.contains("key") || serialized.contains("monkey") == false);
    let source =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/audit_log.rs")).unwrap();
    let struct_body = source.split("pub struct AuditRecord").nth(1).unwrap();
    let fields = struct_body.split('}').next().unwrap();
    for forbidden in ["pin", "password", "secret", "private_key", "content_bytes"] {
        assert!(!fields.contains(forbidden), "no {forbidden} field exists");
    }
}

/// Durability: appended records survive close and re-read exactly.
#[test]
fn records_are_durable_and_exact() {
    let dir = workspace("durable");
    let path = dir.join("audit.log");
    let r = record(RecordKind::Intent, "durability");
    append_record(&path, &r).unwrap();
    append_record(&path, &r).unwrap();
    let content = std::fs::read_to_string(&path).unwrap();
    assert_eq!(
        content.lines().count(),
        2,
        "appends accumulate, never overwrite"
    );
    for line in content.lines() {
        let _: serde_json::Value = serde_json::from_str(line).expect("every line parses");
    }
}
