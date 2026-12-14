//! Batch execution engine (slice 07.02).
//!
//! Executes an explicitly validated manifest item by item under the
//! durable journal state machine. Safety ordering is structural: every
//! item's input bytes are re-read and re-hashed immediately before the
//! operation, and the certificate fingerprint is compared against the
//! manifest binding — any drift blocks the item before signing, never
//! after. Publishing is journal-controlled no-overwrite; the signer
//! never chooses destinations.

use serde::Serialize;
use sha2::Digest as _;
use std::path::Path;

use crate::batch_journal::{
    FileJournal, ItemJournal as _, ItemState, JournalRecord, SyntheticOperationResult,
    execute_synthetic_item,
};
use crate::batch_preview::BatchManifest;
use crate::cms_sign::SyntheticSigner;
use crate::sign_perform::{SignBytesError, sign_pdf_bytes};

fn sha256_hex(data: &[u8]) -> String {
    format!("{:x}", sha2::Sha256::digest(data))
}

#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct ItemReceipt {
    pub item_id: String,
    pub input_sha256: String,
    pub output_sha256: Option<String>,
    /// Journal-terminal vocabulary: succeeded/failed/blocked/unknown.
    pub state: String,
    /// Blocking or failure detail — never a secret-bearing string.
    pub detail: Option<String>,
}

#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct BatchExecution {
    pub receipts: Vec<ItemReceipt>,
    pub succeeded: u32,
    pub blocked: u32,
    pub failed: u32,
    pub unknown: u32,
    /// complete only when every item succeeded; partial otherwise.
    pub aggregate: String,
}

/// Execute the manifest against the filesystem exactly as reviewed.
/// `journal` must be open at the batch's durable path. `on_error_stop`
/// is the reviewed stop/continue decision — stop leaves remaining items
/// untouched (not_started), never skipped-and-forgotten.
pub fn execute_batch(
    manifest: &BatchManifest,
    journal: &mut FileJournal,
    signer: &SyntheticSigner,
    on_error_stop: bool,
) -> BatchExecution {
    let signer_cert_sha256 = sha256_hex(&signer.certificate_der());
    execute_batch_binding(
        manifest,
        journal,
        signer,
        on_error_stop,
        &signer_cert_sha256,
    )
}

/// Execute with an explicit certificate-binding digest — the fixture-
/// backed execution path: the manifest binding is checked against the
/// SELECTED certificate's stable digest while the signer performs only
/// the mechanics (sign-execute house pattern). Passing the signer's
/// own digest reproduces [`execute_batch`] exactly.
pub fn execute_batch_binding(
    manifest: &BatchManifest,
    journal: &mut FileJournal,
    signer: &SyntheticSigner,
    on_error_stop: bool,
    expected_certificate_sha256: &str,
) -> BatchExecution {
    let signer_cert_sha256 = expected_certificate_sha256.to_string();
    let mut receipts = Vec::new();
    let mut halted = false;
    for item in &manifest.items {
        if halted {
            continue;
        }
        let receipt = execute_item(item, journal, signer, &signer_cert_sha256);
        let terminal_bad = receipt.state != "succeeded";
        receipts.push(receipt);
        if terminal_bad && on_error_stop {
            halted = true;
        }
    }
    summarize(receipts)
}

fn execute_item(
    item: &crate::batch_preview::BatchItem,
    journal: &mut FileJournal,
    signer: &SyntheticSigner,
    signer_cert_sha256: &str,
) -> ItemReceipt {
    let base = ItemReceipt {
        item_id: item.item_id.clone(),
        input_sha256: item.input_sha256.clone(),
        output_sha256: None,
        state: "blocked".into(),
        detail: None,
    };
    // Certificate binding first: the reviewed fingerprint must be exactly
    // the certificate about to sign. Drift blocks before any file read.
    if item.certificate_sha256 != signer_cert_sha256 {
        let _ = append_terminal(journal, &item.item_id, ItemState::Blocked);
        return ItemReceipt {
            detail: Some("certificate-binding-mismatch".into()),
            ..base
        };
    }
    // Re-read and re-hash the exact input bytes immediately before the
    // operation — a replaced input blocks before signing, per B04.
    let input_bytes = match std::fs::read(Path::new(&item.input_path)) {
        Ok(bytes) => bytes,
        Err(_) => {
            let _ = append_terminal(journal, &item.item_id, ItemState::Blocked);
            return ItemReceipt {
                detail: Some("input-unreadable".into()),
                ..base
            };
        }
    };
    if sha256_hex(&input_bytes) != item.input_sha256 {
        let _ = append_terminal(journal, &item.item_id, ItemState::Blocked);
        return ItemReceipt {
            detail: Some("input-changed-after-review".into()),
            ..base
        };
    }
    let output_path = item.output_path.clone();
    let state = execute_synthetic_item(
        journal,
        &item.item_id,
        || {
            let field_name = item
                .parameters
                .iter()
                .find(|parameter| parameter.name == "field_name")
                .map(|parameter| parameter.value.as_str())
                .unwrap_or("SignetSignature-1");
            match sign_pdf_bytes(&input_bytes, field_name, signer) {
                Ok(bytes) => SyntheticOperationResult::Output(bytes),
                Err(SignBytesError::UnsupportedInput) => SyntheticOperationResult::DefiniteFailure,
                Err(SignBytesError::SigningFailed) => SyntheticOperationResult::Uncertain,
            }
        },
        |bytes| {
            crate::publish::publish_new_file(Path::new(&output_path), bytes)
                .map(|()| sha2::Sha256::digest(bytes).into())
                .map_err(|error| std::io::Error::other(error.reason))
        },
    );
    match state {
        Ok(ItemState::Succeeded { output_hash }) => ItemReceipt {
            output_sha256: Some(hex_bytes(&output_hash)),
            state: "succeeded".into(),
            ..base_no_state(item)
        },
        Ok(ItemState::Failed) => ItemReceipt {
            detail: Some("operation-failed".into()),
            state: "failed".into(),
            ..base_no_state(item)
        },
        Ok(ItemState::Unknown) | Err(_) => ItemReceipt {
            detail: Some("outcome-uncertain".into()),
            state: "unknown".into(),
            ..base_no_state(item)
        },
        Ok(_) => unreachable!("journal yields only terminal states"),
    }
}

fn base_no_state(item: &crate::batch_preview::BatchItem) -> ItemReceipt {
    ItemReceipt {
        item_id: item.item_id.clone(),
        input_sha256: item.input_sha256.clone(),
        output_sha256: None,
        state: String::new(),
        detail: None,
    }
}

fn hex_bytes(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn append_terminal(
    journal: &mut FileJournal,
    item_id: &str,
    state: ItemState,
) -> std::io::Result<()> {
    let record = JournalRecord::new(item_id, state)?;
    journal.append(&record)
}

fn summarize(receipts: Vec<ItemReceipt>) -> BatchExecution {
    let mut execution = BatchExecution {
        succeeded: 0,
        blocked: 0,
        failed: 0,
        unknown: 0,
        aggregate: String::new(),
        receipts,
    };
    for receipt in &execution.receipts {
        match receipt.state.as_str() {
            "succeeded" => execution.succeeded += 1,
            "blocked" => execution.blocked += 1,
            "failed" => execution.failed += 1,
            _ => execution.unknown += 1,
        }
    }
    let total = execution.receipts.len() as u32;
    execution.aggregate = if execution.succeeded == total && total > 0 {
        "complete".into()
    } else {
        "partial".into()
    };
    execution
}

// ===== Execute-path ceremony (issue #59 slice 1) =====
// Same authorization discipline as every execute surface: the human
// supplies the manifest digest independently because a file cannot
// prove anyone read it. Validation, authorization and live revalidation
// all precede item one; per-item drift blocking does the rest.

use crate::batch_preview::preview_manifest;
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BatchExecuteError {
    PlanUnreadable,
    ManifestInvalid,
    /// No authorization digest supplied — the manifest file itself
    /// is never proof of inspection.
    AuthorizationMissing,
    /// Supplied digest is not the canonical manifest digest — the
    /// human authorized something else, or nothing at all.
    AuthorizationMismatch,
    /// Live re-validation at execute time disagrees with the review-
    /// time state — drifted inputs, colliding outputs, schema problems
    /// surface here undifferentiated because the engine's per-item
    /// blocking is the granular layer.
    LiveValidationFailed,
    /// The journal's durable path cannot be opened — crash-safety is
    /// mandatory, never best-effort.
    JournalUnavailable,
    /// The synthetic signer cannot be constructed in this environment.
    SigningUnavailable,
    /// The manifest's certificate binding does not resolve unambiguously
    /// in the fixture — or the manifest binds multiple certificates,
    /// which this execution surface honestly does not support.
    CertificateUnresolved,
}

impl BatchExecuteError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::PlanUnreadable => "plan-unreadable",
            Self::ManifestInvalid => "batch-manifest-invalid",
            Self::AuthorizationMissing => "authorization-missing",
            Self::AuthorizationMismatch => "authorization-mismatch",
            Self::LiveValidationFailed => "batch-live-validation-failed",
            Self::JournalUnavailable => "batch-journal-unavailable",
            Self::SigningUnavailable => "batch-signing-unavailable",
            Self::CertificateUnresolved => "certificate-unresolved",
        }
    }
}

/// The manifest digest the human copies out of `batch preview` output
/// — canonical serialization, exactly the preview's own computation,
/// so the digest means the same thing on both sides of the ceremony.
pub fn manifest_digest(text: &str) -> Result<String, BatchExecuteError> {
    let manifest: BatchManifest =
        serde_json::from_str(text).map_err(|_| BatchExecuteError::ManifestInvalid)?;
    let canonical =
        serde_json::to_string(&manifest).map_err(|_| BatchExecuteError::ManifestInvalid)?;
    Ok(format!("{:x}", sha2::Sha256::digest(canonical.as_bytes())))
}

/// Execute a reviewed manifest. `authorization` is the caller-supplied
/// digest proving inspection. `fixture` is mandatory for exactly the
/// sign-execute reason: synthetic execution is fixture-backed or it
/// does not happen — ephemeral signing is the mechanism, never the
/// identity, so the certificate binding resolves through the fixture.
pub fn execute_manifest_plan(
    manifest_text: &str,
    authorization: Option<&str>,
    journal_path: &Path,
    fixture: &Path,
) -> Result<BatchExecution, BatchExecuteError> {
    let digest = manifest_digest(manifest_text)?;
    let authorization = authorization.ok_or(BatchExecuteError::AuthorizationMissing)?;
    if authorization != digest {
        return Err(BatchExecuteError::AuthorizationMismatch);
    }
    // Re-validate against LIVE state — execute-time truth, not review-time.
    let preview =
        preview_manifest(manifest_text).map_err(|_| BatchExecuteError::LiveValidationFailed)?;
    let _ = &preview;
    let manifest: BatchManifest =
        serde_json::from_str(manifest_text).map_err(|_| BatchExecuteError::ManifestInvalid)?;
    // Single-certificate manifests only: multi-certificate execution
    // needs per-item signer resolution the engine does not carry —
    // honestly refused, never approximated.
    let mut distinct = std::collections::HashSet::new();
    for item in &manifest.items {
        distinct.insert(item.certificate_sha256.clone());
    }
    if distinct.len() != 1 {
        return Err(BatchExecuteError::CertificateUnresolved);
    }
    let certificate = distinct.into_iter().next().expect("one distinct");
    // The certificate the manifest binds must resolve unambiguously in
    // the fixture — this IS the drift check in fixture-backed mode: a
    // substituted fixture fails resolution before any signing.
    crate::token::select_fixture(fixture, &certificate, None)
        .map_err(|_| BatchExecuteError::CertificateUnresolved)?;
    let mut journal =
        FileJournal::open(journal_path).map_err(|_| BatchExecuteError::JournalUnavailable)?;
    let signer = SyntheticSigner::generate().map_err(|_| BatchExecuteError::SigningUnavailable)?;
    let on_error_stop = manifest.on_error == "stop";
    Ok(execute_batch_binding(
        &manifest,
        &mut journal,
        &signer,
        on_error_stop,
        &certificate,
    ))
}

/// The journal path convention: beside the plan file, deterministic,
/// so crash recovery knows exactly where to look without invention.
pub fn journal_path_for(plan_path: &std::path::Path) -> PathBuf {
    let mut journal = plan_path.as_os_str().to_owned();
    journal.push(".journal");
    PathBuf::from(journal)
}
