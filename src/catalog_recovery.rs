//! Identity catalog crash recovery (slice 15.05): interruption evidence
//! is detected, never hidden. The catalog write is temporary-file +
//! sync + atomic rename, so a crash leaves at most a stranded temporary
//! file beside an intact-or-absent catalog — never a torn catalog.
//! Recovery reports exactly what happened and what state is durable.

use serde::Serialize;

/// The recoverable states of a catalog directory after any
/// interruption. Every state is mechanically distinguishable.
#[derive(Clone, Copy, Debug, Serialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum CatalogState {
    /// Catalog present and parseable; no interruption debris.
    Intact,
    /// No catalog and no debris — never initialized or fully removed.
    Absent,
    /// Stranded temporary file with a VALID catalog present: crash
    /// happened after rename but before cleanup, or a second write was
    /// interrupted early. The catalog is authoritative; the temporary
    /// is debris.
    InterruptedCatalogIntact,
    /// Stranded temporary file with NO valid catalog: crash happened
    /// mid-write before the rename. Nothing committed — the honest
    /// state is absent-with-debris, never a partial recovery invention.
    InterruptedNothingCommitted,
    /// Catalog file exists but does not parse — corruption outside the
    /// atomic-write design. Fail closed: never guess at contents.
    Corrupt,
}

#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct RecoveryReport {
    pub state: CatalogState,
    /// Catalog entries recoverable — zero unless state is Intact or
    /// InterruptedCatalogIntact.
    pub entries_recoverable: usize,
    pub debris_present: bool,
    /// What recovery action is safe. Recovery NEVER deletes user data
    /// silently — debris removal is reported as a proposal, not done.
    pub safe_action: &'static str,
}

/// Inspect a catalog directory and report the exact recovery state.
/// Pure read-only analysis — recovery proposals never execute silently.
pub fn assess_recovery(directory: &std::path::Path) -> RecoveryReport {
    let catalog = directory.join("identity-catalog.json");
    let temporary = directory.join("identity-catalog.tmp");
    let catalog_bytes = std::fs::read(&catalog).ok();
    let debris_present = temporary.exists();
    let catalog_valid = catalog_bytes
        .as_ref()
        .map(|bytes| serde_json::from_slice::<serde_json::Value>(bytes).is_ok())
        .unwrap_or(false);
    let entries = catalog_bytes
        .as_ref()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(bytes).ok())
        .and_then(|v| v["identities"].as_array().map(|a| a.len()))
        .unwrap_or(0);
    let (state, safe_action) = match (catalog_bytes.is_some(), catalog_valid, debris_present) {
        (true, true, false) => (CatalogState::Intact, "none-required"),
        (false, _, false) => (CatalogState::Absent, "none-required"),
        (true, true, true) => (
            CatalogState::InterruptedCatalogIntact,
            "catalog-authoritative-debris-removal-proposed",
        ),
        (false, _, true) => (
            CatalogState::InterruptedNothingCommitted,
            "nothing-committed-debris-removal-proposed",
        ),
        (true, false, _) => (
            CatalogState::Corrupt,
            "fail-closed-manual-inspection-required-never-auto-delete",
        ),
    };
    let entries_recoverable = if matches!(
        state,
        CatalogState::Intact | CatalogState::InterruptedCatalogIntact
    ) {
        entries
    } else {
        0
    };
    RecoveryReport {
        state,
        entries_recoverable,
        debris_present,
        safe_action,
    }
}
