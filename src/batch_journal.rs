use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

const MAX_ITEM_ID_BYTES: usize = 1024;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemState {
    NotStarted,
    Started,
    Succeeded { output_hash: [u8; 32] },
    Failed,
    Blocked,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JournalRecord {
    item_id: String,
    entry: ItemState,
}

impl JournalRecord {
    pub fn new(item_id: &str, entry: ItemState) -> io::Result<Self> {
        validate_item_id(item_id)?;
        if entry == ItemState::NotStarted {
            return Err(invalid_input("not-started-is-not-a-journal-entry"));
        }
        Ok(Self {
            item_id: item_id.to_owned(),
            entry,
        })
    }

    pub fn item_id(&self) -> &str {
        &self.item_id
    }

    pub fn entry(&self) -> &ItemState {
        &self.entry
    }
}

pub trait ItemJournal {
    fn append(&mut self, record: &JournalRecord) -> io::Result<()>;
}

impl<F: FnMut(&JournalRecord) -> io::Result<()>> ItemJournal for F {
    fn append(&mut self, record: &JournalRecord) -> io::Result<()> {
        self(record)
    }
}

pub struct FileJournal {
    file: File,
    failed: bool,
    path: PathBuf,
}

impl FileJournal {
    pub fn open(path: &Path) -> io::Result<Self> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        let complete_len = complete_prefix_len(&bytes);
        decode_records(&bytes[..complete_len])?;
        if complete_len != bytes.len() {
            file.set_len(complete_len as u64)?;
            file.sync_all()?;
        }
        drop(file);
        let file = OpenOptions::new().append(true).open(path)?;
        Ok(Self {
            file,
            failed: false,
            path: path.to_path_buf(),
        })
    }
}

impl FileJournal {
    /// The journal's own path — recovery re-reads the durable record from
    /// disk rather than trusting any in-memory view.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl ItemJournal for FileJournal {
    fn append(&mut self, record: &JournalRecord) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::other("journal append previously failed"));
        }
        let result = self
            .file
            .write_all(encode_record(record).as_bytes())
            .and_then(|()| self.file.sync_all());
        if result.is_err() {
            self.failed = true;
        }
        result
    }
}

pub enum SyntheticOperationResult {
    Output(Vec<u8>),
    DefiniteFailure,
    Uncertain,
}

pub fn execute_synthetic_item<J, T, P>(
    journal: &mut J,
    item_id: &str,
    operation: T,
    publish_output_durably: P,
) -> io::Result<ItemState>
where
    J: ItemJournal,
    T: FnOnce() -> SyntheticOperationResult,
    P: FnOnce(&[u8]) -> io::Result<[u8; 32]>,
{
    let intent = JournalRecord::new(item_id, ItemState::Started)?;
    journal.append(&intent)?;
    let entry = match operation() {
        SyntheticOperationResult::DefiniteFailure => ItemState::Failed,
        SyntheticOperationResult::Uncertain => ItemState::Unknown,
        SyntheticOperationResult::Output(bytes) => match publish_output_durably(&bytes) {
            Err(_) => ItemState::Unknown,
            Ok(output_hash) => ItemState::Succeeded { output_hash },
        },
    };
    let record = JournalRecord {
        item_id: item_id.to_owned(),
        entry,
    };
    if journal.append(&record).is_err() {
        Ok(ItemState::Unknown)
    } else {
        Ok(entry)
    }
}

pub fn recover_item_state(path: &Path, item_id: &str) -> io::Result<ItemState> {
    validate_item_id(item_id)?;
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(ItemState::NotStarted);
        }
        Err(error) => return Err(error),
    };
    let complete_len = complete_prefix_len(&bytes);
    let mut entries = Vec::new();
    for record in decode_records(&bytes[..complete_len])? {
        if record.item_id() == item_id {
            entries.push(*record.entry());
        }
    }
    match entries.as_slice() {
        [] => Ok(ItemState::NotStarted),
        [ItemState::Started] => Ok(ItemState::Unknown),
        [ItemState::Started, terminal] if terminal != &ItemState::Started => Ok(*terminal),
        // A lone Blocked record means the item never reached signing
        // intent — blocked before token access, honestly terminal. Any
        // other intentless outcome (success/failure without intent) is
        // impossible by construction and stays corrupt.
        [ItemState::Blocked] => Ok(ItemState::Blocked),
        _ => Err(corrupt()),
    }
}

fn validate_item_id(item_id: &str) -> io::Result<()> {
    let invalid = item_id.is_empty()
        || item_id.len() > MAX_ITEM_ID_BYTES
        || item_id.chars().any(char::is_control);
    if invalid {
        return Err(invalid_input("invalid-item-id"));
    }
    Ok(())
}

fn invalid_input(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WireRecord {
    schema_version: u8,
    item_id: String,
    entry: ItemState,
}

fn encode_record(record: &JournalRecord) -> String {
    let wire = WireRecord {
        schema_version: 1,
        item_id: record.item_id().to_owned(),
        entry: *record.entry(),
    };
    let mut encoded = serde_json::to_string(&wire).expect("journal record serialization");
    encoded.push('\n');
    encoded
}

fn decode_records(bytes: &[u8]) -> io::Result<Vec<JournalRecord>> {
    let mut records = Vec::new();
    for chunk in bytes.split_inclusive(|byte| *byte == b'\n') {
        let Some(line) = chunk.strip_suffix(b"\n") else {
            return Err(corrupt());
        };
        records.push(decode_record(line)?);
    }
    Ok(records)
}

fn decode_record(line: &[u8]) -> io::Result<JournalRecord> {
    let wire: WireRecord = serde_json::from_slice(line).map_err(|_| corrupt())?;
    if wire.schema_version != 1 || wire.entry == ItemState::NotStarted {
        return Err(corrupt());
    }
    validate_item_id(&wire.item_id).map_err(|_| corrupt())?;
    Ok(JournalRecord {
        item_id: wire.item_id,
        entry: wire.entry,
    })
}

fn complete_prefix_len(bytes: &[u8]) -> usize {
    bytes
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map_or(0, |index| index + 1)
}

fn corrupt() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "corrupt-journal-record")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::RefCell,
        panic::{self, AssertUnwindSafe},
        rc::Rc,
        sync::atomic::{AtomicUsize, Ordering},
    };

    const HASH: [u8; 32] = [7; 32];
    const SUCCESS: ItemState = ItemState::Succeeded { output_hash: HASH };
    const INTENT: &str = "{\"schema_version\":1,\"item_id\":\"item-1\",\"entry\":\"started\"}\n";
    type Events = Rc<RefCell<Vec<&'static str>>>;
    type Op = SyntheticOperationResult;
    static NEXT_JOURNAL: AtomicUsize = AtomicUsize::new(0);

    fn push(events: &Events, event: &'static str) {
        events.borrow_mut().push(event);
    }

    fn assert_events(events: &Events, expected: &[&'static str]) {
        assert_eq!(events.borrow().as_slice(), expected);
    }

    fn memory_journal(
        events: Events,
        fail_at: usize,
    ) -> impl FnMut(&JournalRecord) -> io::Result<()> {
        let mut appends = 0;
        move |_record| {
            appends += 1;
            if appends == fail_at {
                push(&events, "journal-error");
                return Err(io::Error::other("injected journal failure"));
            }
            push(&events, if appends == 1 { "started" } else { "terminal" });
            Ok(())
        }
    }

    fn journal_path(name: &str) -> std::path::PathBuf {
        let id = NEXT_JOURNAL.fetch_add(1, Ordering::Relaxed);
        let file = format!("signet-journal-{}-{name}-{id}.journal", std::process::id());
        std::env::temp_dir().join(file)
    }

    fn output() -> Op {
        Op::Output(b"synthetic output".to_vec())
    }

    fn token(events: Events, result: Op) -> impl FnOnce() -> Op {
        move || {
            push(&events, "token");
            result
        }
    }

    fn publish_ok(events: Events) -> impl FnOnce(&[u8]) -> io::Result<[u8; 32]> {
        move |bytes| {
            assert_eq!(bytes, b"synthetic output");
            push(&events, "publish");
            Ok(HASH)
        }
    }

    fn run_case(
        journal: &mut impl ItemJournal,
        events: &Events,
        result: Op,
        publish: impl FnOnce(&[u8]) -> io::Result<[u8; 32]>,
    ) -> io::Result<ItemState> {
        execute_synthetic_item(journal, "item-1", token(events.clone(), result), publish)
    }

    fn execute_output(
        journal: &mut impl ItemJournal,
        item_id: &str,
        events: &Events,
    ) -> io::Result<ItemState> {
        let operation = token(events.clone(), output());
        let publish = publish_ok(events.clone());
        execute_synthetic_item(journal, item_id, operation, publish)
    }

    fn success_line(byte: u8) -> String {
        let output_hash = [byte; 32];
        let entry = ItemState::Succeeded { output_hash };
        encode_record(&JournalRecord::new("item-1", entry).unwrap())
    }

    fn append_raw(path: &Path, bytes: &[u8]) {
        let mut file = OpenOptions::new().append(true).open(path).unwrap();
        file.write_all(bytes).unwrap();
        file.sync_all().unwrap();
    }

    fn assert_state(path: &Path, state: ItemState) {
        assert_eq!(recover_item_state(path, "item-1").unwrap(), state);
    }

    fn assert_crashed(action: impl FnOnce()) {
        assert!(panic::catch_unwind(AssertUnwindSafe(action)).is_err());
    }

    fn crash_file(
        name: &str,
        operation: impl FnOnce() -> Op,
        publish: impl FnOnce(&[u8]) -> io::Result<[u8; 32]>,
    ) {
        let path = journal_path(name);
        let mut journal = FileJournal::open(&path).unwrap();
        assert_crashed(move || {
            let _ = execute_synthetic_item(&mut journal, "item-1", operation, publish);
        });
        assert_state(&path, ItemState::Unknown);
    }

    #[test]
    fn memory_journal_boundaries_are_ordered_and_honest() {
        let events = Events::default();
        let mut journal = memory_journal(events.clone(), 0);
        let status = run_case(&mut journal, &events, output(), publish_ok(events.clone()));
        assert_eq!(status.unwrap(), SUCCESS);
        assert_events(&events, &["started", "token", "publish", "terminal"]);

        let events = Events::default();
        let mut journal = memory_journal(events.clone(), 1);
        let unavailable = run_case(&mut journal, &events, output(), publish_ok(events.clone()));
        assert!(unavailable.is_err());
        assert_events(&events, &["journal-error"]);

        for (result, expected) in [
            (Op::DefiniteFailure, ItemState::Failed),
            (Op::Uncertain, ItemState::Unknown),
        ] {
            let events = Events::default();
            let mut journal = memory_journal(events.clone(), 0);
            let status = run_case(&mut journal, &events, result, publish_ok(events.clone()));
            assert_eq!(status.unwrap(), expected);
            assert_events(&events, &["started", "token", "terminal"]);
        }

        let events = Events::default();
        let mut journal = memory_journal(events.clone(), 0);
        let publish_events = events.clone();
        let publish = move |_: &[u8]| {
            push(&publish_events, "publish");
            Err(io::Error::other("output not durable"))
        };
        let status = run_case(&mut journal, &events, output(), publish);
        assert_eq!(status.unwrap(), ItemState::Unknown);
        assert_events(&events, &["started", "token", "publish", "terminal"]);

        let events = Events::default();
        let mut journal = memory_journal(events.clone(), 2);
        let status = run_case(&mut journal, &events, output(), publish_ok(events.clone()));
        assert_eq!(status.unwrap(), ItemState::Unknown);
        assert_events(&events, &["started", "token", "publish", "journal-error"]);
    }

    #[test]
    fn incomplete_tail_is_uncommitted_and_complete_corruption_fails_closed() {
        let path = journal_path("missing-intent");
        assert_state(&path, ItemState::NotStarted);
        let intent = INTENT;
        std::fs::write(&path, &intent[..intent.len() - 2]).unwrap();
        assert_state(&path, ItemState::NotStarted);
        std::fs::write(&path, INTENT).unwrap();
        assert_state(&path, ItemState::Unknown);

        let partial = journal_path("trailing-partial");
        std::fs::write(&partial, INTENT).unwrap();
        append_raw(&partial, &[0xe2, 0x98]);
        assert_state(&partial, ItemState::Unknown);
        append_raw(&partial, b"\n");
        assert!(recover_item_state(&partial, "item-1").is_err());
        assert!(FileJournal::open(&partial).is_err());
    }

    #[test]
    fn crash_between_durable_intent_and_token_recovers_unknown() {
        let path = journal_path("crash-after-intent");
        let events = Events::default();
        let mut file_journal = FileJournal::open(&path).unwrap();
        let mut journal = move |record: &JournalRecord| -> io::Result<()> {
            file_journal.append(record)?;
            panic!("simulated crash after durable intent")
        };
        assert_crashed(|| {
            let _ = execute_output(&mut journal, "item-1", &events);
        });
        assert!(events.borrow().is_empty());
        assert_state(&path, ItemState::Unknown);
    }

    #[test]
    fn crashes_after_token_or_publish_recover_unknown_without_success() {
        let events = Events::default();
        let operation_events = events.clone();
        let operation = move || -> Op {
            push(&operation_events, "token");
            panic!("simulated crash after token call")
        };
        crash_file("crash-after-token", operation, |_: &[u8]| {
            unreachable!("publish must not run")
        });
        assert_events(&events, &["token"]);

        let events = Events::default();
        let publish_events = events.clone();
        crash_file(
            "crash-after-publish",
            token(events.clone(), output()),
            move |_: &[u8]| {
                push(&publish_events, "publish");
                panic!("simulated crash before success receipt")
            },
        );
        assert_events(&events, &["token", "publish"]);
    }

    #[test]
    fn file_journal_truncates_torn_tail_before_the_next_append() {
        let path = journal_path("truncate-tail");
        std::fs::write(&path, INTENT).unwrap();
        append_raw(&path, b"partial-without-newline");
        let mut journal = FileJournal::open(&path).unwrap();
        let events = Events::default();
        let status = execute_output(&mut journal, "item-2", &events);
        assert_eq!(status.unwrap(), SUCCESS);
        assert_eq!(recover_item_state(&path, "item-2").unwrap(), SUCCESS);
        assert_state(&path, ItemState::Unknown);
    }

    #[test]
    fn file_journal_round_trips_unicode_item_and_success_without_output_bytes() {
        let path = journal_path("round-trip");
        let events = Events::default();
        let item_id = "synthetic-item-☃-with|pipe";
        let mut journal = FileJournal::open(&path).unwrap();
        let status = execute_output(&mut journal, item_id, &events);
        assert_eq!(status.unwrap(), SUCCESS);
        assert_eq!(recover_item_state(&path, item_id).unwrap(), SUCCESS);
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(raw.contains("output_hash"));
        assert!(!raw.contains("synthetic output"));
    }

    #[test]
    fn conflicting_or_intentless_journal_fails_closed() {
        let intent = INTENT;
        let success = success_line(1);
        let cases = [
            success.clone(),
            format!("{intent}{}{}", success_line(1), success_line(2)),
            format!("{intent}{success}{success}"),
        ];
        let path = journal_path("conflict");
        for raw in cases {
            std::fs::write(&path, raw).unwrap();
            assert!(recover_item_state(&path, "item-1").is_err());
        }
    }
}
