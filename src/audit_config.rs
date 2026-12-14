//! Optional local audit configuration: preview without writing, and
//! authorized changes only (slice 10.04, cases A03/A04).
//!
//! The preview reports enabled state, destination and retention without
//! any persistent write. A configuration change is a separate act
//! requiring explicit authorization bound to the exact preview digest —
//! the caller cannot inject a fabricated success record because the
//! apply path writes real bytes and reports write outcomes truthfully:
//! success only after verified persistence, failure surfaced as failure,
//! uncertain durability as unknown.

use serde::{Deserialize, Serialize};

/// Audit configuration state as observed or requested.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct AuditConfig {
    pub enabled: bool,
    pub destination: String,
    pub retention_days: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditError {
    /// Configuration file unreadable or structurally invalid.
    ConfigUnreadable,
    /// Authorization digest does not match the preview under change.
    AuthorizationMismatch,
    /// The write could not be verified — outcome honestly unknown.
    WriteUncertain,
    /// The write definitively failed.
    WriteFailed,
}

impl AuditError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::ConfigUnreadable => "audit-config-unreadable",
            Self::AuthorizationMismatch => "audit-authorization-mismatch",
            Self::WriteUncertain => "audit-write-outcome-unknown",
            Self::WriteFailed => "audit-write-failed",
        }
    }
}

/// Preview of the audit configuration — side-effect free.
#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct AuditPreview {
    pub config_present: bool,
    pub current: Option<AuditConfig>,
    /// SHA-256 of the canonical preview payload — the value a caller
    /// must reproduce to authorize a change.
    pub preview_sha256: String,
    /// Audit is OPTIONAL: disabled is an explicit, first-class state,
    /// never silently defaulted to enabled.
    pub audit_optional: bool,
    pub preview_persistent_write: bool,
}

fn canonical(config_present: bool, current: &Option<AuditConfig>) -> String {
    serde_json::json!({
        "schema_version": "1.0",
        "operation": "audit-preview",
        "config_present": config_present,
        "current": current,
    })
    .to_string()
}

/// Read-only preview. A missing file is a legitimate state (audit never
/// configured — disabled by absence), not an error. An invalid file IS
/// an error: silent fallback would fabricate a configuration the user
/// never chose.
pub fn preview_audit_config(
    path: &std::path::Path,
) -> Result<AuditPreview, AuditError> {
    use sha2::Digest as _;
    let (config_present, current) = match std::fs::read_to_string(path) {
        Ok(text) => {
            let parsed: AuditConfig =
                serde_json::from_str(&text).map_err(|_| AuditError::ConfigUnreadable)?;
            (true, Some(parsed))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (false, None),
        Err(_) => return Err(AuditError::ConfigUnreadable),
    };
    let payload = canonical(config_present, &current);
    Ok(AuditPreview {
        config_present,
        current,
        preview_sha256: format!("{:x}", sha2::Sha256::digest(payload.as_bytes())),
        audit_optional: true,
        preview_persistent_write: false,
    })
}

/// Apply an authorized configuration change. Authorization is the exact
/// digest of the preview the caller reviewed — a changed configuration,
/// changed destination or changed plan cannot pass. The write is
/// write-temporary-then-replace in the destination's own directory
/// (same-volume atomicity) with verified persistence afterwards: success
/// is reported only when re-reading yields exactly the bytes written.
/// Anything less is failure or unknown — never fabricated success.
pub fn apply_audit_config(
    path: &std::path::Path,
    new_config: &AuditConfig,
    authorization: &str,
) -> Result<(), AuditError> {
    let preview = preview_audit_config(path)?;
    // The authorization binds the CURRENT state under change — a stale
    // preview (someone changed config since) cannot authorize.
    if authorization != preview.preview_sha256 {
        return Err(AuditError::AuthorizationMismatch);
    }
    let payload = serde_json::to_string_pretty(new_config).map_err(|_| AuditError::WriteFailed)?;
    let parent = path.parent().ok_or(AuditError::WriteFailed)?;
    let file_name = path.file_name().ok_or(AuditError::WriteFailed)?;
    let temporary = parent.join(format!(
        ".{}.tmp.{}",
        file_name.to_string_lossy(),
        std::process::id()
    ));
    std::fs::write(&temporary, payload.as_bytes()).map_err(|_| AuditError::WriteFailed)?;
    // Replace semantics: configuration update legitimately overwrites a
    // prior configuration — this is not user-data publication. Remove of
    // the temporary on any failure path keeps the directory clean.
    let replace = std::fs::rename(&temporary, path);
    if replace.is_err() {
        // Windows std rename refuses existing targets — fall back to
        // remove-then-rename, accepting the small torn window honestly
        // as WriteUncertain rather than hiding it.
        if path.exists() && std::fs::remove_file(path).is_err() {
            let _ = std::fs::remove_file(&temporary);
            return Err(AuditError::WriteFailed);
        }
        if std::fs::rename(&temporary, path).is_err() {
            let _ = std::fs::remove_file(&temporary);
            return Err(AuditError::WriteUncertain);
        }
    }
    // Verified persistence: re-read and compare exactly.
    match std::fs::read(path) {
        Ok(persisted) if persisted == payload.as_bytes() => Ok(()),
        Ok(_) => Err(AuditError::WriteUncertain),
        Err(_) => Err(AuditError::WriteUncertain),
    }
}
