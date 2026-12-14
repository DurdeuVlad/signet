//! Offline installation preview (slice 14.01): shows the candidate
//! version, checksum, selected paths, collisions, PATH effects and the
//! rollback shape — without writing anything anywhere. An installation
//! preview that writes is a failed installation, so the module holds
//! no write machinery at all.

use serde::Serialize;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InstallPreviewError {
    /// Candidate binary unreadable or missing.
    CandidateUnreadable,
    /// Claimed checksum does not match the candidate bytes — abort
    /// before any switch consideration (case I03 shape).
    CandidateHashMismatch,
}

impl InstallPreviewError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::CandidateUnreadable => "install-candidate-unreadable",
            Self::CandidateHashMismatch => "install-candidate-hash-mismatch",
        }
    }
}

/// Collision state at one target path.
#[derive(Clone, Copy, Debug, Serialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum PathState {
    /// Nothing exists — clean install position.
    Free,
    /// A file exists — collision that must never be silently overwritten.
    Occupied,
    /// Path's parent does not exist — creation would be required.
    ParentMissing,
}

#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct TargetPathReport {
    pub path: String,
    pub state: PathState,
}

#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct InstallPreview {
    pub candidate_sha256: String,
    pub candidate_len: u64,
    /// Version as reported by structural inspection — never executed
    /// in preview (executing the candidate would be running unverified
    /// code). `unknown` when the binary carries no parseable version.
    pub candidate_version: String,
    pub targets: Vec<TargetPathReport>,
    /// Whether the user PATH already contains the launcher directory —
    /// duplicates must never be added (case I05).
    pub path_already_present: bool,
    pub path_entries_scanned: u32,
    /// Rollback shape: what a rollback would restore — honest even when
    /// the answer is "nothing to restore" on fresh installs.
    pub rollback_target: &'static str,
    /// Collisions that would block installation without explicit
    /// resolution — never silently resolvable.
    pub blocking_collisions: Vec<String>,
    pub preview_persistent_write: bool,
    pub preview_executed_candidate: bool,
}

/// Extract a version string from PE version resources if present —
/// byte inspection only. Simplest honest answer for self-built binaries:
/// scan for the UTF-16 "FileVersion" value pattern. Absent means unknown,
/// never fabricated.
fn pe_version_hint(bytes: &[u8]) -> String {
    // UTF-16LE "FileVersion" marker scan — best-effort informational.
    let marker: Vec<u8> = "FileVersion"
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    if let Some(pos) = bytes.windows(marker.len()).position(|w| w == marker) {
        // Version string typically follows within the next 100 bytes as
        // UTF-16 digits and dots.
        let window = &bytes[pos..(pos + 200).min(bytes.len())];
        let text = String::from_utf16_lossy(
            &window
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect::<Vec<_>>(),
        );
        for token in text.split(|c: char| c == '\0' || c.is_control()) {
            let candidate = token.trim_matches(|c: char| !c.is_ascii_digit() && c != '.');
            if candidate.chars().filter(|c| c.is_ascii_digit()).count() >= 1
                && candidate.contains('.')
                && candidate.len() < 24
            {
                return candidate.to_string();
            }
        }
    }
    "unknown".into()
}

/// Build the offline install preview. Pure analysis: reads the candidate
/// and target paths, writes nothing, executes nothing.
pub fn preview_install(
    candidate: &std::path::Path,
    expected_sha256: Option<&str>,
    targets: &[std::path::PathBuf],
    launcher_dir: &std::path::Path,
) -> Result<InstallPreview, InstallPreviewError> {
    use sha2::Digest as _;
    let bytes = std::fs::read(candidate).map_err(|_| InstallPreviewError::CandidateUnreadable)?;
    if bytes.len() > 512 * 1024 * 1024 {
        return Err(InstallPreviewError::CandidateUnreadable);
    }
    let hash = format!("{:x}", sha2::Sha256::digest(&bytes));
    if let Some(expected) = expected_sha256
        && expected != hash
    {
        return Err(InstallPreviewError::CandidateHashMismatch);
    }
    let mut reports = Vec::new();
    let mut blocking = Vec::new();
    for target in targets {
        let state = if target.exists() {
            blocking.push(target.display().to_string());
            PathState::Occupied
        } else if !target.parent().map(|p| p.exists()).unwrap_or(false) {
            PathState::ParentMissing
        } else {
            PathState::Free
        };
        reports.push(TargetPathReport {
            path: target.display().to_string(),
            state,
        });
    }
    // PATH analysis: count entries, detect the launcher directory
    // already present (case-insensitive, trailing-slash tolerant on
    // Windows).
    let path_var = std::env::var("PATH").unwrap_or_default();
    let entries: Vec<&str> = path_var.split(';').filter(|e| !e.is_empty()).collect();
    let normalize = |p: &str| p.trim_end_matches(['\\', '/']).to_lowercase();
    let launcher_normalized = normalize(&launcher_dir.display().to_string());
    let already = entries.iter().any(|e| normalize(e) == launcher_normalized);
    let any_occupied = !blocking.is_empty();
    Ok(InstallPreview {
        candidate_sha256: hash,
        candidate_len: bytes.len() as u64,
        candidate_version: pe_version_hint(&bytes),
        targets: reports,
        path_already_present: already,
        path_entries_scanned: entries.len() as u32,
        rollback_target: if any_occupied {
            "existing-file-preserved-rollback-restores-prior-launcher"
        } else {
            "nothing-to-restore-fresh-position"
        },
        blocking_collisions: blocking,
        preview_persistent_write: false,
        preview_executed_candidate: false,
    })
}
