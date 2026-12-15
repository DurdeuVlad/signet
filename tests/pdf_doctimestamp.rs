//! Acceptance evidence for archival document timestamps (issue #27,
//! slice A): a document-timestamp revision embeds byte-preservingly,
//! the token binds to the exact byte-range spans, and validation
//! through the platform verifier confirms the cryptographic binding
//! end-to-end using a live openssl synthetic TSA. The TSA fixtures
//! are generated per-test in a temporary directory — fully synthetic,
//! throwaway, and the test skips honestly when openssl is absent.

#![cfg(windows)]

use signet::pdf_signwrite::{embed_cms, prepare_timestamp_revision};
use signet::timestamp_request::encode_timestamp_query;
use signet::timestamp_validate::validate_timestamp_token;

fn unsigned_pdf() -> Vec<u8> {
    use lopdf::{Document, Object, dictionary};
    let mut doc = Document::with_version("1.5");
    let pages_id = doc.new_object_id();
    let catalog = dictionary! { "Type" => "Catalog", "Pages" => Object::Reference(pages_id) };
    let catalog_id = doc.add_object(Object::Dictionary(catalog));
    let page_id = doc.new_object_id();
    let page = dictionary! { "Type" => "Page", "Parent" => Object::Reference(pages_id), "MediaBox" => vec![0.into(), 0.into(), 200.into(), 200.into()] };
    doc.objects.insert(page_id, Object::Dictionary(page));
    let pages = dictionary! { "Type" => "Pages", "Kids" => vec![Object::Reference(page_id)], "Count" => 1i64 };
    doc.objects.insert(pages_id, Object::Dictionary(pages));
    doc.trailer.set("Root", Object::Reference(catalog_id));
    let mut bytes = Vec::new();
    doc.save_to(&mut bytes).unwrap();
    bytes
}

fn openssl() -> bool {
    std::process::Command::new("openssl")
        .arg("version")
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}

/// Generate a throwaway TSA (key, cert, config) in a temp directory.
/// The `[tsa_conf]` section carrying `default_tsa` is the non-obvious
/// piece — openssl's ts app looks up that group, and without it reply
/// generation fails with a bare NCONF error. Discovered empirically.
fn synthetic_tsa(dir: &std::path::Path) -> Option<()> {
    let run = |args: &[&str]| -> bool {
        std::process::Command::new("openssl")
            .args(args)
            .current_dir(dir)
            .output()
            .map(|output| output.status.success())
            .unwrap_or(false)
    };
    if !run(&[
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-keyout",
        "tsa.key",
        "-out",
        "tsa.crt",
        "-days",
        "3650",
        "-nodes",
        "-subj",
        "/CN=Synthetic TSA",
        "-addext",
        "extendedKeyUsage=critical,timeStamping",
    ]) {
        return None;
    }
    let base = dir.to_string_lossy().replace('\\', "/");
    let config = format!(
        "[ tsa ]\ndefault_tsa = tsa_config1\n[ tsa_conf ]\ndefault_tsa = tsa_config1\n\
         [ tsa_config1 ]\nserial = {base}/serial\nsigner_cert = {base}/tsa.crt\n\
         signer_key = {base}/tsa.key\nsigner_digest = sha256\ndefault_policy = 1.2.3.4.1\n\
         digests = sha256\naccuracy = secs:1\nordering = yes\ntsa_name = yes\ness_cert_id_chain = no\n"
    );
    std::fs::write(dir.join("tsaca.cnf"), config).ok()?;
    std::fs::write(dir.join("serial"), "01\n").ok()?;
    Some(())
}

/// Ask the synthetic TSA for a token over the query — a REAL
/// cross-tool timestamp issued by openssl, not a mock.
fn tsa_reply(dir: &std::path::Path, query: &[u8], tag: &str) -> Option<Vec<u8>> {
    let query_path = dir.join(format!("query-{tag}.tsq"));
    let reply_path = dir.join(format!("reply-{tag}.tsr"));
    std::fs::write(&query_path, query).ok()?;
    let output = std::process::Command::new("openssl")
        .args([
            "ts",
            "-reply",
            "-config",
            "tsaca.cnf",
            "-queryfile",
            query_path.to_str()?,
            "-out",
            reply_path.to_str()?,
            "-token_out",
        ])
        .current_dir(dir)
        .output()
        .ok()?;
    let bytes = std::fs::read(&reply_path).ok()?;
    if bytes.is_empty() && !output.status.success() {
        return None;
    }
    Some(bytes)
}

/// The exact bytes a document timestamp signs: byte-range span one
/// concatenated with span two — the whole document except the
/// Contents hex hole.
fn byte_range_bytes(bytes: &[u8], range: [u64; 4]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&bytes[range[0] as usize..(range[0] + range[1]) as usize]);
    out.extend_from_slice(&bytes[range[2] as usize..(range[2] + range[3]) as usize]);
    out
}

#[test]
fn archival_timestamp_binds_to_exact_document_bytes() {
    if !openssl() {
        eprintln!("skipping: openssl unavailable — environment limitation recorded");
        return;
    }
    let dir = std::env::temp_dir().join(format!(
        "signet-lta-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    if synthetic_tsa(&dir).is_none() {
        eprintln!("skipping: synthetic TSA generation failed — recorded");
        return;
    }

    let input = unsigned_pdf();
    let mut prepared =
        prepare_timestamp_revision(&input, "SignetArchive-1").expect("timestamp revision prepares");
    // Byte preservation of the prepare step itself.
    assert_eq!(
        &prepared.bytes[..input.len()],
        input.as_slice(),
        "the input revision is byte-preserved before timestamping"
    );

    // Hash the byte-range spans, build a real RFC 3161 query, ask the
    // live synthetic TSA.
    use sha2::Digest as _;
    let span_bytes = byte_range_bytes(&prepared.bytes, prepared.byte_range);
    let digest = sha2::Sha256::digest(&span_bytes);
    let nonce = 0x42u64;
    let query = encode_timestamp_query(&digest.into(), nonce);
    let token = tsa_reply(&dir, &query, "archive").expect("synthetic TSA answers");
    assert!(
        token.len() > 100,
        "a real token is substantial: {}",
        token.len()
    );

    // Embed and validate: the token cryptographically binds to the
    // exact span bytes — not approximately, through the platform
    // verifier's own imprint comparison.
    embed_cms(&mut prepared, &token).expect("token fits the hole");
    let final_bytes = &prepared.bytes;
    let final_spans = byte_range_bytes(final_bytes, prepared.byte_range);
    assert_eq!(
        span_bytes, final_spans,
        "byte-range spans are invariant under embedding — the hole never participates"
    );
    // Without TSA authorization filtering (empty = we test binding not
    // authorization here); the dedicated validate tests already cover
    // authorization layering.
    let fingerprint = tsa_cert_fingerprint(&dir);
    let validation = validate_timestamp_token(&token, &final_spans, None, &[fingerprint])
        .expect("token validates cryptographically against the exact document bytes");
    assert!(validation.imprint_matches_data);

    // Structural proof: the document carries a DocTimeStamp dictionary
    // and parses as a valid incrementally-updated PDF.
    let text = String::from_utf8_lossy(final_bytes);
    assert!(text.contains("/DocTimeStamp"), "doc timestamp type present");
    assert!(text.contains("/ETSI.RFC3161"), "subfilter correct");
    lopdf::Document::load_mem(final_bytes).expect("final document parses");
}

fn tsa_cert_fingerprint(dir: &std::path::Path) -> String {
    use sha2::Digest as _;
    // DER fingerprint of the synthetic TSA cert — extract with openssl.
    let der_path = dir.join("tsa.der");
    let status = std::process::Command::new("openssl")
        .args([
            "x509",
            "-in",
            "tsa.crt",
            "-outform",
            "DER",
            "-out",
            der_path.to_str().unwrap(),
        ])
        .current_dir(dir)
        .output()
        .expect("openssl runs");
    assert!(status.status.success());
    let der = std::fs::read(&der_path).unwrap();
    sha2::Sha256::digest(&der)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[test]
fn tampered_span_bytes_break_timestamp_binding() {
    if !openssl() {
        eprintln!("skipping: openssl unavailable");
        return;
    }
    let dir = std::env::temp_dir().join(format!(
        "signet-lta-tamper-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    if synthetic_tsa(&dir).is_none() {
        eprintln!("skipping: TSA generation failed");
        return;
    }
    let input = unsigned_pdf();
    let prepared = prepare_timestamp_revision(&input, "SignetArchive-1").unwrap();
    use sha2::Digest as _;
    let span_bytes = byte_range_bytes(&prepared.bytes, prepared.byte_range);
    let digest = sha2::Sha256::digest(&span_bytes);
    let query = encode_timestamp_query(&digest.into(), 7);
    let token = tsa_reply(&dir, &query, "tamper").unwrap();
    // Tamper: validate the token against DIFFERENT bytes — the binding
    // must fail cryptographically, proving the positive case is real.
    let mut wrong = span_bytes.clone();
    wrong[0] ^= 0xff;
    let fingerprint = tsa_cert_fingerprint(&dir);
    assert!(
        validate_timestamp_token(&token, &wrong, None, std::slice::from_ref(&fingerprint)).is_err(),
        "stale or mismatched evidence never validates — binding is exact"
    );
    // And validate correct bytes DO pass — the control direction.
    assert!(
        validate_timestamp_token(&token, &span_bytes, None, &[fingerprint]).is_ok(),
        "control: correct bytes validate"
    );
}
