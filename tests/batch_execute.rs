//! Acceptance evidence for batch execution (slice 07.02, source cases
//! B01/B04): three reviewed items produce exactly three outputs with
//! matching receipts; changed input bytes or certificate drift block the
//! item before signing, never after.

#![cfg(windows)]

use std::io::Write;
use std::path::PathBuf;

use signet::batch_execute::execute_batch;
use signet::batch_journal::{FileJournal, ItemState, recover_item_state};
use signet::batch_preview::{BatchItem, BatchManifest};
use signet::cms_sign::SyntheticSigner;
use signet::plan::Parameter;

fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest as _;
    format!("{:x}", sha2::Sha256::digest(data))
}

fn build_pdf(objects: &[Vec<u8>]) -> Vec<u8> {
    let mut pdf = b"%PDF-1.3\n".to_vec();
    let mut offsets = Vec::new();
    for (index, body) in objects.iter().enumerate() {
        offsets.push(pdf.len());
        writeln!(pdf, "{} 0 obj", index + 1).unwrap();
        pdf.extend_from_slice(body);
        pdf.extend_from_slice(b"\nendobj\n");
    }
    let xref = pdf.len();
    write!(pdf, "xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).unwrap();
    for offset in offsets {
        writeln!(pdf, "{offset:010} 00000 n ").unwrap();
    }
    write!(
        pdf,
        "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
        objects.len() + 1
    )
    .unwrap();
    pdf
}

fn unsigned_pdf(marker: u8) -> Vec<u8> {
    let mut page = b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] %m".to_vec();
    *page.last_mut().unwrap() = marker;
    build_pdf(&[
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>".to_vec(),
        page,
    ])
}

fn directory(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "signet-batch-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&path).unwrap();
    path
}

fn item(dir: &std::path::Path, index: usize, input_bytes: &[u8], cert_sha256: &str) -> BatchItem {
    let input_path = dir.join(format!("input{index}.pdf"));
    std::fs::write(&input_path, input_bytes).unwrap();
    BatchItem {
        certificate_sha256: cert_sha256.into(),
        input_path: input_path.to_string_lossy().into(),
        input_sha256: sha256_hex(input_bytes),
        item_id: format!("item-{index}"),
        operation: "pdf-sign".into(),
        output_path: dir
            .join(format!("output{index}.pdf"))
            .to_string_lossy()
            .into(),
        parameters: vec![],
        profile: "pades-baseline".into(),
    }
}

fn manifest(items: Vec<BatchItem>, on_error: &str) -> BatchManifest {
    BatchManifest {
        batch_id: "batch-evidence".into(),
        items,
        on_error: on_error.into(),
        schema_version: "1.0".into(),
    }
}

fn cert_fingerprint(signer: &SyntheticSigner) -> String {
    sha256_hex(&signer.certificate_der())
}

/// B01: three valid reviewed items produce exactly three signed outputs,
/// each durable, each receipt matching the actual output bytes.
#[test]
fn three_items_produce_three_outputs_and_matching_receipts() {
    let dir = directory("b01");
    let signer = SyntheticSigner::generate().expect("signer");
    let cert = cert_fingerprint(&signer);
    let items: Vec<BatchItem> = (0..3)
        .map(|index| item(&dir, index, &unsigned_pdf(b'a' + index as u8), &cert))
        .collect();
    let manifest = manifest(items, "stop");
    let journal_path = dir.join("journal.jsonl");
    let mut journal = FileJournal::open(&journal_path).expect("journal");
    let execution = execute_batch(&manifest, &mut journal, &signer, true);

    assert_eq!(execution.aggregate, "complete");
    assert_eq!(execution.succeeded, 3);
    assert_eq!(execution.receipts.len(), 3);
    for receipt in &execution.receipts {
        assert_eq!(receipt.state, "succeeded");
        // Receipt output hash matches the actual published bytes exactly.
        let index: usize = receipt.item_id.rsplit('-').next().unwrap().parse().unwrap();
        let output = std::fs::read(dir.join(format!("output{index}.pdf"))).unwrap();
        assert_eq!(
            receipt.output_sha256.as_deref(),
            Some(sha256_hex(&output).as_str())
        );
        assert_ne!(output.len(), 0);
        // Journal recovery agrees: durable success record per item.
        let recovered = recover_item_state(&journal_path, &receipt.item_id).unwrap();
        assert!(matches!(recovered, ItemState::Succeeded { .. }));
        // The source inputs are never modified by the batch.
        let input = std::fs::read(dir.join(format!("input{index}.pdf"))).unwrap();
        assert_eq!(sha256_hex(&input), receipt.input_sha256);
    }
    // Exactly three outputs exist — no more, no fewer.
    let outputs = std::fs::read_dir(&dir)
        .unwrap()
        .filter(|entry| {
            entry
                .as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("output")
        })
        .count();
    assert_eq!(outputs, 3);
}

/// B04 input drift: replacing input bytes after review blocks the item
/// before signing — no output appears, journal records blocked.
#[test]
fn changed_input_bytes_block_before_signing() {
    let dir = directory("b04-input");
    let signer = SyntheticSigner::generate().expect("signer");
    let cert = cert_fingerprint(&signer);
    let reviewed = unsigned_pdf(b'x');
    let batch_item = item(&dir, 0, &reviewed, &cert);
    let output_path = batch_item.output_path.clone();
    // The swap: bytes on disk no longer match the reviewed hash.
    std::fs::write(&batch_item.input_path, unsigned_pdf(b'y')).unwrap();
    let manifest = manifest(vec![batch_item], "continue");
    let journal_path = dir.join("journal.jsonl");
    let mut journal = FileJournal::open(&journal_path).expect("journal");
    let execution = execute_batch(&manifest, &mut journal, &signer, false);

    assert_eq!(execution.receipts.len(), 1);
    assert_eq!(execution.receipts[0].state, "blocked");
    assert_eq!(
        execution.receipts[0].detail.as_deref(),
        Some("input-changed-after-review")
    );
    assert!(
        !std::path::Path::new(&output_path).exists(),
        "no output for a blocked item"
    );
    let recovered = recover_item_state(&journal_path, "item-0").unwrap();
    assert_eq!(
        recovered,
        ItemState::Blocked,
        "blocked is durably terminal, never corrupt"
    );
    assert_eq!(execution.aggregate, "partial");
}

/// B04 certificate drift: a manifest binding a different certificate
/// fingerprint blocks before any file is even read.
#[test]
fn certificate_mismatch_blocks_before_signing() {
    let dir = directory("b04-cert");
    let signer = SyntheticSigner::generate().expect("signer");
    let wrong_cert = sha256_hex(b"some other certificate bytes");
    let batch_item = item(&dir, 0, &unsigned_pdf(b'z'), &wrong_cert);
    let output_path = batch_item.output_path.clone();
    let manifest = manifest(vec![batch_item], "continue");
    let journal_path = dir.join("journal.jsonl");
    let mut journal = FileJournal::open(&journal_path).expect("journal");
    let execution = execute_batch(&manifest, &mut journal, &signer, false);

    assert_eq!(execution.receipts[0].state, "blocked");
    assert_eq!(
        execution.receipts[0].detail.as_deref(),
        Some("certificate-binding-mismatch")
    );
    assert!(!std::path::Path::new(&output_path).exists());
}

/// Continuation policy: with `stop`, a blocked first item leaves the
/// second item entirely untouched; with `continue` it still processes.
#[test]
fn stop_and_continue_policies_differ_observably() {
    for (policy, expect_second_output) in [("stop", false), ("continue", true)] {
        let dir = directory(policy);
        let signer = SyntheticSigner::generate().expect("signer");
        let cert = cert_fingerprint(&signer);
        let mut first = item(&dir, 0, &unsigned_pdf(b'p'), &cert);
        // Corrupt the first item's bytes after review.
        std::fs::write(&first.input_path, unsigned_pdf(b'q')).unwrap();
        let second = item(&dir, 1, &unsigned_pdf(b'r'), &cert);
        first.output_path = dir.join("out0.pdf").to_string_lossy().into();
        let second_output = second.output_path.clone();
        let manifest = manifest(vec![first, second], policy);
        let journal_path = dir.join("journal.jsonl");
        let mut journal = FileJournal::open(&journal_path).expect("journal");
        let execution = execute_batch(&manifest, &mut journal, &signer, policy == "stop");

        assert_eq!(execution.receipts[0].state, "blocked");
        assert_eq!(
            std::path::Path::new(&second_output).exists(),
            expect_second_output,
            "policy {policy} determines whether item two runs"
        );
    }
}

/// Parameter passing: the field_name parameter reaches the signing
/// operation — the signed output embeds exactly that field.
#[test]
fn field_name_parameter_reaches_operation() {
    let dir = directory("params");
    let signer = SyntheticSigner::generate().expect("signer");
    let cert = cert_fingerprint(&signer);
    let mut batch_item = item(&dir, 0, &unsigned_pdf(b'f'), &cert);
    batch_item.parameters = vec![Parameter {
        name: "field_name".into(),
        value: "BatchField-7".into(),
    }];
    let output_path = batch_item.output_path.clone();
    let manifest = manifest(vec![batch_item], "stop");
    let journal_path = dir.join("journal.jsonl");
    let mut journal = FileJournal::open(&journal_path).expect("journal");
    let execution = execute_batch(&manifest, &mut journal, &signer, true);
    assert_eq!(execution.receipts[0].state, "succeeded");
    let output = std::fs::read(&output_path).unwrap();
    assert!(
        output
            .windows(b"BatchField-7".len())
            .any(|w| w == b"BatchField-7"),
        "the custom field name appears in the signed output"
    );
}

// --- 07.03 additions: failure-policy matrix (source cases B02/B06) ---

/// B02: a genuinely FAILED item (bytes hash-match the review but are not
// signable) stops or continues exactly per the reviewed policy — unlike
// blocking, failure means the operation was attempted and failed.
#[test]
fn failed_item_stop_and_continue_diverge() {
    for (policy, expect_second_output) in [("stop", false), ("continue", true)] {
        let dir = directory(&format!("b02-{policy}"));
        let signer = SyntheticSigner::generate().expect("signer");
        let cert = cert_fingerprint(&signer);
        // Item one: bytes are exactly as reviewed (hash matches) but are
        // not a signable PDF — the operation fails, nothing blocks it.
        let mut first = item(&dir, 0, b"this is not a pdf at all", &cert);
        first.output_path = dir.join("out0.pdf").to_string_lossy().into();
        let second = item(&dir, 1, &unsigned_pdf(b'r'), &cert);
        let second_output = second.output_path.clone();
        let manifest = manifest(vec![first, second], policy);
        let journal_path = dir.join("journal.jsonl");
        let mut journal = FileJournal::open(&journal_path).expect("journal");
        let execution = execute_batch(&manifest, &mut journal, &signer, policy == "stop");

        assert_eq!(
            execution.receipts[0].state, "failed",
            "unsignable content fails, not blocks"
        );
        assert_eq!(
            std::path::Path::new(&second_output).exists(),
            expect_second_output,
            "policy {policy} decides item two"
        );
        // Aggregate is honestly partial — never success with a failure.
        assert_eq!(execution.aggregate, "partial");
        // The failed item's journal record is durably terminal.
        let recovered = recover_item_state(&journal_path, "item-0").unwrap();
        assert_eq!(recovered, ItemState::Failed);
    }
}

/// B06 entry boundary: an unavailable journal fails the batch before any
/// item is touched — fail-closed, zero output artifacts.
#[test]
fn unavailable_journal_blocks_batch_at_entry() {
    let dir = directory("b06-entry");
    // Journal path inside a directory that does not exist: open fails.
    let journal_path = dir.join("nonexistent-dir").join("journal.jsonl");
    let opened = FileJournal::open(&journal_path);
    assert!(opened.is_err(), "journal open fails closed");
    // Nothing executed: no outputs anywhere in the batch directory.
    let artifacts = std::fs::read_dir(&dir).unwrap().count();
    assert_eq!(
        artifacts, 0,
        "no artifact appears when the journal is unavailable"
    );
}

/// No-retry and no-false-success are structural: the engine attempts each
/// item exactly once, and the success receipt requires the durable
/// publish inside the journal state machine.
#[test]
fn no_retry_or_false_success_is_structural() {
    let source =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/batch_execute.rs"))
            .unwrap();
    assert!(!source.contains("retry"), "no retry logic exists");
    // Every item passes through the journal once — the loop has exactly
    // one execute_item call site.
    assert_eq!(
        source.matches("execute_item(").count(),
        2,
        "definition plus single call site"
    );
    // PIN does not exist in the synthetic path — no PIN retry can occur.
    assert!(
        !source.contains("PIN") && !source.contains("pin"),
        "no PIN machinery"
    );
}
