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
    let signer_cert_sha256 = match signer.certificate_der() {
        Ok(der) => sha256_hex(&der),
        Err(_) => {
            // a signer whose certificate cannot encode blocks every item —
            // evidence must never carry a fabricated fingerprint
            let receipts = manifest
                .items
                .iter()
                .map(|item| ItemReceipt {
                    item_id: item.item_id.clone(),
                    input_sha256: String::new(),
                    output_sha256: None,
                    state: "blocked".to_string(),
                    detail: Some("signer-certificate-unavailable".to_string()),
                })
                .collect();
            return summarize(receipts);
        }
    };
    let mut receipts = Vec::new();
    let mut halted = false;
    for item in &manifest.items {
        if halted {
            // Honest per-item evidence: a stop-policy skip is a durable
            // blocked outcome, never a silent absence from the record.
            let _ = append_terminal(journal, &item.item_id, ItemState::Blocked);
            receipts.push(ItemReceipt {
                item_id: item.item_id.clone(),
                input_sha256: item.input_sha256.clone(),
                output_sha256: None,
                state: "blocked".into(),
                detail: Some("not-reached-stop-policy".into()),
            });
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
    // Recovery first: the journal is the durable record of what already
    // happened. Terminal outcomes are never re-executed — a re-run of an
    // interrupted batch resumes honestly from evidence, not from amnesia.
    // Uncertain items are never retried automatically: an uncertain item
    // may have signed and published already, so retrying could duplicate
    // a side effect. Human review decides, never the machinery.
    if let Ok(recovered) = crate::batch_journal::recover_item_state(journal.path(), &item.item_id) {
        match recovered {
            ItemState::Succeeded { output_hash } => {
                return ItemReceipt {
                    output_sha256: Some(hex_bytes(&output_hash)),
                    state: "succeeded".into(),
                    detail: Some("recovered-terminal-state".into()),
                    ..base_no_state(item)
                };
            }
            ItemState::Failed => {
                return ItemReceipt {
                    detail: Some("recovered-terminal-state".into()),
                    state: "failed".into(),
                    ..base_no_state(item)
                };
            }
            ItemState::Blocked => {
                return ItemReceipt {
                    detail: Some("recovered-terminal-state".into()),
                    ..base
                };
            }
            ItemState::Unknown => {
                return ItemReceipt {
                    detail: Some("uncertain-never-retried".into()),
                    ..base
                };
            }
            ItemState::NotStarted | ItemState::Started => {}
        }
    }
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
