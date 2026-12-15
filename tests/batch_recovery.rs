//! B05 acceptance evidence: interrupted batches recover honestly — the
//! durable journal decides what already happened, terminal outcomes are
//! never re-executed, and uncertain items are never retried automatically.

use signet::batch_execute::execute_batch;
use signet::batch_journal::ItemJournal;
use signet::batch_journal::{FileJournal, ItemState, JournalRecord, recover_item_state};
use signet::batch_preview::BatchManifest;
use signet::cms_sign::SyntheticSigner;
use std::io::Write;

fn build_pdf() -> Vec<u8> {
    let objects: Vec<Vec<u8>> = vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 1 1] >>".to_vec(),
    ];
    let mut pdf = b"%PDF-1.3
"
    .to_vec();
    let mut offsets = Vec::new();
    for (index, body) in objects.iter().enumerate() {
        offsets.push(pdf.len());
        writeln!(pdf, "{} 0 obj", index + 1).unwrap();
        pdf.extend_from_slice(body);
        pdf.extend_from_slice(
            b"
endobj
",
        );
    }
    let xref = pdf.len();
    write!(
        pdf,
        "xref
0 {}
0000000000 65535 f 
",
        objects.len() + 1
    )
    .unwrap();
    for offset in offsets {
        writeln!(pdf, "{offset:010} 00000 n ").unwrap();
    }
    write!(
        pdf,
        "trailer
<< /Size {} /Root 1 0 R  >>
startxref
{xref}
%%EOF
",
        objects.len() + 1
    )
    .unwrap();
    pdf
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest as _;
    format!("{:x}", sha2::Sha256::digest(data))
}

struct Fixture {
    dir: std::path::PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn fixture() -> Fixture {
    let mut dir = std::path::PathBuf::new();
    for attempt in 0..100u32 {
        let candidate =
            std::env::temp_dir().join(format!("signet-batchrec-{}-{attempt}", std::process::id()));
        if std::fs::create_dir(&candidate).is_ok() {
            dir = candidate;
            break;
        }
    }
    assert!(!dir.as_os_str().is_empty(), "unique fixture dir");
    Fixture { dir }
}

fn write_input(fixture: &Fixture, name: &str) -> (std::path::PathBuf, String) {
    let path = fixture.dir.join(name);
    let bytes = build_pdf();
    std::fs::write(&path, &bytes).unwrap();
    (path, sha256_hex(&bytes))
}

fn manifest_text(
    input: &std::path::Path,
    digest: &str,
    output: &std::path::Path,
    certificate: &str,
) -> String {
    serde_json::json!({
        "schema_version": "1.0",
        "batch_id": "recovery-evidence",
        "on_error": "stop",
        "items": [{
            "item_id": "item-1",
            "operation": "pdf-sign",
            "input_path": input.to_string_lossy(),
            "input_sha256": digest,
            "output_path": output.to_string_lossy(),
            "certificate_sha256": certificate,
            "profile": "basic"
        }]
    })
    .to_string()
}

fn signer_fingerprint() -> String {
    let signer = SyntheticSigner::generate_persistent().unwrap();
    sha256_hex(&signer.certificate_der().unwrap())
}

#[test]
fn crash_fixtures_yield_specified_states() {
    let fixture = fixture();
    let journal_path = fixture.dir.join("crash.journal");
    // Before intent: no records at all — not_started.
    assert_eq!(
        recover_item_state(&journal_path, "item-1").unwrap(),
        ItemState::NotStarted
    );
    // After intent (token call started) but before any terminal record —
    // the exact crash window B05 names: outcome is unknown, never success.
    {
        let mut journal = FileJournal::open(&journal_path).unwrap();
        journal
            .append(&JournalRecord::new("item-1", ItemState::Started).unwrap())
            .unwrap();
    }
    assert_eq!(
        recover_item_state(&journal_path, "item-1").unwrap(),
        ItemState::Unknown
    );
    // After output publication: the terminal record is durable — recovery
    // reports the exact terminal state, never unknown.
    {
        let mut journal = FileJournal::open(&journal_path).unwrap();
        journal
            .append(
                &JournalRecord::new(
                    "item-1",
                    ItemState::Succeeded {
                        output_hash: [7u8; 32],
                    },
                )
                .unwrap(),
            )
            .unwrap();
    }
    assert_eq!(
        recover_item_state(&journal_path, "item-1").unwrap(),
        ItemState::Succeeded {
            output_hash: [7u8; 32]
        }
    );
}

#[test]
fn rerun_recovers_terminal_items_without_reexecution() {
    let fixture = fixture();
    let (input, digest) = write_input(&fixture, "in.pdf");
    let output = fixture.dir.join("out.pdf");
    let fingerprint = signer_fingerprint();
    let text = manifest_text(&input, &digest, &output, &fingerprint);
    let manifest: BatchManifest = serde_json::from_str(&text).unwrap();
    let journal_path = fixture.dir.join("run.journal");
    let signer = SyntheticSigner::generate_persistent().unwrap();
    // First run signs and publishes.
    let first = {
        let mut journal = FileJournal::open(&journal_path).unwrap();
        execute_batch(&manifest, &mut journal, &signer, true)
    };
    assert_eq!(first.receipts[0].state, "succeeded");
    assert!(output.exists());
    let bytes_after_first = std::fs::read(&output).unwrap();
    // Corrupt the input after the first run: if the re-run re-executed,
    // the input drift would block the item. Recovery must instead report
    // the durable terminal state without touching the filesystem.
    std::fs::write(&input, b"drifted-after-completion").unwrap();
    let second = {
        let mut journal = FileJournal::open(&journal_path).unwrap();
        execute_batch(&manifest, &mut journal, &signer, true)
    };
    assert_eq!(second.receipts[0].state, "succeeded");
    assert_eq!(
        second.receipts[0].detail.as_deref(),
        Some("recovered-terminal-state")
    );
    assert_eq!(
        second.receipts[0].output_sha256,
        first.receipts[0].output_sha256
    );
    // Output bytes untouched — no republication happened.
    assert_eq!(std::fs::read(&output).unwrap(), bytes_after_first);
}

#[test]
fn uncertain_items_are_never_retried_automatically() {
    let fixture = fixture();
    let (input, digest) = write_input(&fixture, "in.pdf");
    let output = fixture.dir.join("out.pdf");
    let fingerprint = signer_fingerprint();
    let text = manifest_text(&input, &digest, &output, &fingerprint);
    let manifest: BatchManifest = serde_json::from_str(&text).unwrap();
    let journal_path = fixture.dir.join("uncertain.journal");
    // Simulate the crash-after-intent window: a lone Started record.
    {
        let mut journal = FileJournal::open(&journal_path).unwrap();
        journal
            .append(&JournalRecord::new("item-1", ItemState::Started).unwrap())
            .unwrap();
    }
    let signer = SyntheticSigner::generate_persistent().unwrap();
    let execution = {
        let mut journal = FileJournal::open(&journal_path).unwrap();
        execute_batch(&manifest, &mut journal, &signer, true)
    };
    assert_eq!(execution.receipts[0].state, "blocked");
    assert_eq!(
        execution.receipts[0].detail.as_deref(),
        Some("uncertain-never-retried")
    );
    // Never retried means exactly that: no output, no signature attempt.
    assert!(!output.exists());
}
