//! Acceptance evidence for attached/detached P7S creation (slice 04.04).
//! Harness note: openssl extraction canonicalizes LF to CRLF in default
//! text mode — the -binary flag is mandatory for byte-exact extraction
//! evidence. Discovered by the all-256-values test catching byte 0x0A
//! becoming 0x0D 0x0A — the signature itself verified either way.
//! both forms verify with independent openssl; wrong detached bytes
//! fail; encapsulated extraction is byte-exact. Openssl is invoked as a
//! subprocess — the independent-implementation proof the acceptance
//! demands. Tests skip honestly when openssl is unavailable.

#![cfg(windows)]

use signet::cms_sign::SyntheticSigner;

const CONTENT: &[u8] = b"byte-exact content for cross-tool verification proof";

fn workspace(tag: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "signet-p7s-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&path).unwrap();
    path
}

fn openssl_verify(
    p7s: &std::path::Path,
    content: Option<&std::path::Path>,
    out: &std::path::Path,
) -> bool {
    let mut command = std::process::Command::new("openssl");
    command
        .args(["cms", "-verify", "-binary", "-inform", "DER", "-in"])
        .arg(p7s)
        .arg("-noverify")
        .arg("-out")
        .arg(out);
    if let Some(content) = content {
        command.arg("-content").arg(content);
    }
    command
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn openssl_available() -> bool {
    std::process::Command::new("openssl")
        .arg("version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// C08 acceptance: detached output verifies with independent openssl.
#[test]
fn detached_p7s_verifies_with_openssl() {
    if !openssl_available() {
        eprintln!("skipping: openssl unavailable");
        return;
    }
    let dir = workspace("detached");
    let signer = SyntheticSigner::generate().expect("signer");
    let signature = signer.sign_detached(&[CONTENT]).expect("signs");
    let p7s = dir.join("detached.p7s");
    let content = dir.join("content.bin");
    std::fs::write(&p7s, &signature).unwrap();
    std::fs::write(&content, CONTENT).unwrap();
    assert!(
        openssl_verify(&p7s, Some(&content), &dir.join("out.bin")),
        "independent openssl verifies the detached signature"
    );
}

/// C08 acceptance: attached output verifies with openssl and extraction
/// reproduces the exact original bytes.
#[test]
fn attached_p7s_verifies_and_extracts_byte_exact() {
    if !openssl_available() {
        eprintln!("skipping: openssl unavailable");
        return;
    }
    let dir = workspace("attached");
    let signer = SyntheticSigner::generate().expect("signer");
    let signature = signer.sign_encapsulated(&[CONTENT]).expect("signs");
    assert!(
        signature.len() > CONTENT.len(),
        "encapsulated form carries content inside"
    );
    let p7s = dir.join("attached.p7s");
    std::fs::write(&p7s, &signature).unwrap();
    let extracted = dir.join("extracted.bin");
    assert!(
        openssl_verify(&p7s, None, &extracted),
        "independent openssl verifies the attached signature"
    );
    assert_eq!(
        std::fs::read(&extracted).unwrap(),
        CONTENT,
        "extracted content is byte-exact"
    );
}

/// Wrong detached bytes fail — openssl's independent content comparison
/// rejects, never verifies.
#[test]
fn wrong_detached_bytes_fail_openssl() {
    if !openssl_available() {
        eprintln!("skipping: openssl unavailable");
        return;
    }
    let dir = workspace("wrong");
    let signer = SyntheticSigner::generate().expect("signer");
    let signature = signer.sign_detached(&[CONTENT]).expect("signs");
    let p7s = dir.join("detached.p7s");
    std::fs::write(&p7s, &signature).unwrap();
    let mut wrong = CONTENT.to_vec();
    wrong[0] ^= 0xff;
    let wrong_path = dir.join("wrong.bin");
    std::fs::write(&wrong_path, &wrong).unwrap();
    assert!(
        !openssl_verify(&p7s, Some(&wrong_path), &dir.join("out.bin")),
        "wrong bytes fail independent verification"
    );
    // Truncated content fails too — partial match is not verification.
    let short_path = dir.join("short.bin");
    std::fs::write(&short_path, &CONTENT[..CONTENT.len() - 1]).unwrap();
    assert!(
        !openssl_verify(&p7s, Some(&short_path), &dir.join("out2.bin")),
        "truncated bytes fail independent verification"
    );
}

/// All-256-byte-values content round-trips — binary safety is not
/// limited to text-shaped payloads.
#[test]
fn binary_content_round_trips() {
    if !openssl_available() {
        eprintln!("skipping: openssl unavailable");
        return;
    }
    let dir = workspace("binary");
    let signer = SyntheticSigner::generate().expect("signer");
    let binary: Vec<u8> = (0..=255u8).collect();
    let signature = signer.sign_encapsulated(&[&binary]).expect("signs binary");
    let p7s = dir.join("bin.p7s");
    std::fs::write(&p7s, &signature).unwrap();
    let extracted = dir.join("extracted.bin");
    assert!(openssl_verify(&p7s, None, &extracted));
    assert_eq!(
        std::fs::read(&extracted).unwrap(),
        binary,
        "binary byte-exact"
    );
}

/// Structural: detached form never embeds content — detached output for
/// large content is small relative to it.
#[test]
fn detached_form_excludes_content() {
    let signer = SyntheticSigner::generate().expect("signer");
    let large = vec![0x42u8; 64 * 1024];
    let detached = signer.sign_detached(&[&large]).expect("signs");
    assert!(
        detached.len() < 8 * 1024,
        "detached signature does not embed content: {} bytes for 64k input",
        detached.len()
    );
    let encapsulated = signer.sign_encapsulated(&[&large]).expect("signs");
    assert!(
        encapsulated.len() > 64 * 1024,
        "encapsulated form embeds the content"
    );
}
