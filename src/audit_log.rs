//! Audit recording of actual operation intent and outcomes (slice
//! 10.05, cases A04/A05): intent is recorded BEFORE the operation —
//! when audit is mandatory, intent-write failure stops everything
//! before any token use. Outcomes are recorded after. An intent without
//! an outcome is not corruption: it is exactly the crash-reconciliation
//! shape, pointing at durable artifacts for a human to resolve. No
//! record ever carries secret material — the fields do not exist.

use serde::Serialize;

/// What is being recorded. Intent precedes the operation; outcome
/// follows it. `unknown` outcomes exist because reality sometimes
/// outruns the audit write — recorded honestly, never rounded to
/// success or failure.
#[derive(Clone, Copy, Debug, Serialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum RecordKind {
    Intent,
    Outcome,
}

#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct AuditRecord {
    pub schema_version: &'static str,
    pub kind: RecordKind,
    pub operation: String,
    /// Caller-supplied operation correlation id — the same value on the
    /// intent and its outcome is the reconciliation linkage.
    pub correlation: String,
    pub recorded_at_epoch: i64,
    /// Outcome status — absent on intent records.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditWriteError {
    /// The write could not be completed or verified.
    WriteFailed,
}

impl AuditWriteError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::WriteFailed => "audit-write-failed",
        }
    }
}

/// Serialize one record as a single JSON line. Compact, parseable,
/// appendable — audit lines are never multi-line or pretty-printed.
pub fn serialize_record(record: &AuditRecord) -> String {
    serde_json::to_string(record).expect("audit record serialization is infallible")
}

/// Append one record line durably: write through, flush, and sync the
/// file before reporting success. A record that did not reach stable
/// storage is not a record — failure surfaces honestly.
pub fn append_record(
    path: &std::path::Path,
    record: &AuditRecord,
) -> Result<(), AuditWriteError> {
    use std::io::Write as _;
    let mut line = serialize_record(record);
    line.push('\n');
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|_| AuditWriteError::WriteFailed)?;
    file.write_all(line.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|_| AuditWriteError::WriteFailed)?;
    Ok(())
}

/// Audit mode for one operation — from the resolved configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditMode {
    /// Audit disabled: recording is skipped explicitly, never silently.
    Disabled,
    /// Optional: write failures appear in the receipt but never block.
    Optional,
    /// Mandatory: intent-write failure stops before the operation.
    Mandatory,
}

/// The audit gate result for one operation — what was recorded and what
/// the receipt must carry.
#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct AuditGate {
    pub mode: &'static str,
    pub intent_recorded: bool,
    /// Present when an optional write failed — mandatory failure never
    /// reaches this structure because the operation never runs.
    pub optional_write_failed: bool,
}

/// The mandatory/optional intent gate. Returns either the gate to carry
/// into the operation or — for mandatory mode with a failed write —
/// the error that stops everything BEFORE any token use.
pub fn record_intent(
    mode: AuditMode,
    path: &std::path::Path,
    record: &AuditRecord,
) -> Result<AuditGate, AuditWriteError> {
    debug_assert_eq!(record.kind, RecordKind::Intent);
    append_with_mode(mode, path, record)
}

/// Record the outcome after the operation. Uses the same mode rules;
/// in mandatory mode a failed outcome write surfaces as an error the
/// caller must carry into the operation's own failure reporting — the
/// operation happened, its audit did not, and pretending otherwise
/// would be fabrication.
pub fn record_outcome(
    mode: AuditMode,
    path: &std::path::Path,
    record: &AuditRecord,
) -> Result<AuditGate, AuditWriteError> {
    debug_assert_eq!(record.kind, RecordKind::Outcome);
    append_with_mode(mode, path, record)
}

fn append_with_mode(
    mode: AuditMode,
    path: &std::path::Path,
    record: &AuditRecord,
) -> Result<AuditGate, AuditWriteError> {
    match mode {
        AuditMode::Disabled => Ok(AuditGate {
            mode: "disabled",
            intent_recorded: false,
            optional_write_failed: false,
        }),
        AuditMode::Optional => {
            let failed = append_record(path, record).is_err();
            Ok(AuditGate {
                mode: "optional",
                intent_recorded: !failed,
                optional_write_failed: failed,
            })
        }
        AuditMode::Mandatory => {
            append_record(path, record)?;
            Ok(AuditGate {
                mode: "mandatory",
                intent_recorded: true,
                optional_write_failed: false,
            })
        }
    }
}
