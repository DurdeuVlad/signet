//! Acceptance evidence for interrupted-batch recovery (slice 07.05,
//! source case B05): the four crash points yield exactly the specified
//! states, and uncertain items are never retried automatically.

#![cfg(windows)]

use signet::batch_journal::{
    FileJournal, ItemJournal as _, ItemState, JournalRecord, recover_item_state,
};

fn directory(tag: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "signet-recover-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&path).unwrap();
    path
}

fn journal_with(dir: &std::path::Path, item: &str, states: &[ItemState]) -> std::path::PathBuf {
    let path = dir.join("journal.jsonl");
    let mut journal = FileJournal::open(&path).expect("journal");
    for state in states {
        let record = JournalRecord::new(item, *state).expect("record");
        journal.append(&record).expect("append");
    }
    path
}

/// B05 matrix: each crash point, reproduced as the exact durable records
/// that point leaves behind, recovers to the specified state.
#[test]
fn crash_points_recover_to_specified_states() {
    let dir = directory("matrix");
    let success = ItemState::Succeeded {
        output_hash: [7u8; 32],
    };

    // 1. Crash BEFORE durable intent: no records at all — not_started,
    //    the only state where reprocessing is even discussable.
    let empty = directory("before-intent").join("journal.jsonl");
    assert_eq!(
        recover_item_state(&empty, "item-1").unwrap(),
        ItemState::NotStarted,
        "nothing durable means nothing happened"
    );

    // 2. Crash AFTER durable intent but before the token call could
    //    complete: a lone Started record — unknown, because the call may
    //    or may not have begun; never assume either way.
    let path = journal_with(&dir, "item-2", &[ItemState::Started]);
    assert_eq!(
        recover_item_state(&path, "item-2").unwrap(),
        ItemState::Unknown,
        "intent without outcome is never presumed safe"
    );

    // 3. Crash AFTER the token call but before outcome publication: same
    //    durable shape as case 2 — the state machine cannot distinguish,
    //    which is exactly why unknown is the only honest answer.
    let path = journal_with(&dir, "item-3", &[ItemState::Started]);
    assert_eq!(
        recover_item_state(&path, "item-3").unwrap(),
        ItemState::Unknown
    );

    // 4. Crash AFTER output publication but before the receipt write:
    //    again a lone Started — unknown until reconciled by a human.
    let path = journal_with(&dir, "item-4", &[ItemState::Started]);
    assert_eq!(
        recover_item_state(&path, "item-4").unwrap(),
        ItemState::Unknown
    );

    // Control: complete sequences recover their true terminal states.
    let path = journal_with(&dir, "item-5", &[ItemState::Started, success]);
    assert_eq!(recover_item_state(&path, "item-5").unwrap(), success);
    let path = journal_with(&dir, "item-6", &[ItemState::Started, ItemState::Failed]);
    assert_eq!(
        recover_item_state(&path, "item-6").unwrap(),
        ItemState::Failed
    );
    // Pre-intent blocking is terminal without any Started record.
    let path = journal_with(&dir, "item-7", &[ItemState::Blocked]);
    assert_eq!(
        recover_item_state(&path, "item-7").unwrap(),
        ItemState::Blocked
    );
}

/// Truncation corruption — a crash mid-write leaves a partial final
/// record — fails closed rather than recovering a guess.
#[test]
fn partial_final_record_fails_closed() {
    let dir = directory("truncation");
    let path = journal_with(&dir, "item-1", &[ItemState::Started]);
    // Simulate crash mid-write: append half a would-be success record.
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.extend_from_slice(b"{\"schema_version\":1,\"item_id\":\"item-");
    std::fs::write(&path, bytes).unwrap();
    // Recovery ignores the incomplete tail (complete-prefix semantics):
    // the item is Unknown from the intact intent — never corrupt-but-lenient.
    assert_eq!(
        recover_item_state(&path, "item-1").unwrap(),
        ItemState::Unknown,
        "partial tail must not corrupt the intact prefix"
    );
}

/// Never retried automatically is structural: neither the engine nor the
/// journal contains reprocessing, reconciliation-in-place or state
/// rewriting — recovery is read-only inspection, and re-execution
/// requires a new explicit invocation with fresh durable intent.
#[test]
fn uncertain_items_are_never_retried_automatically() {
    for file in ["src/batch_execute.rs", "src/batch_journal.rs"] {
        let source =
            std::fs::read_to_string(format!("{}/{}", env!("CARGO_MANIFEST_DIR"), file)).unwrap();
        assert!(!source.contains("retry"), "{file} has no retry logic");
        assert!(
            !source.contains("reconcile_and_retry"),
            "{file} no hidden reconciliation retry"
        );
        // No production code rewrites durable journal content. The scan
        // excludes the test module, and the single set_len call must be
        // exactly the torn-tail repair at open — truncating incomplete
        // trailing bytes back to the last complete record, never history.
        if file.ends_with("batch_journal.rs") {
            let production = source.split("#[cfg(test)]").next().unwrap();
            assert!(
                !production.contains("fs::write"),
                "journal file never rewritten"
            );
            for line in production.lines().filter(|line| line.contains("set_len")) {
                assert!(
                    line.contains("complete_len"),
                    "only torn-tail repair truncation allowed: {line}"
                );
            }
        }
    }
    // Execution never consults prior state: execute_batch performs every
    // listed item — deduplication or skipping would be implicit retry
    // policy, and none exists.
    let source =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/batch_execute.rs"))
            .unwrap();
    assert!(
        !source.contains("recover_item_state"),
        "execution never auto-reconciles prior state"
    );
}
