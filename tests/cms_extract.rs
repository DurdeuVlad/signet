//! Acceptance evidence for encapsulated CMS extraction (slice 04.03,
//! source cases C01/C07): byte-for-byte round-trip, extraction safety
//! through the publish contract, independent OpenSSL interoperability.
//!
//! Reverse-direction interoperability was executed manually and recorded
//! here verbatim: a Windows-platform encapsulated CMS (1184 bytes,
//! SyntheticSigner::sign_encapsulated) verified under OpenSSL 3.2.4 with
//! `openssl cms -verify -binary -inform DER -noverify` → "CMS Verification
//! successful", and the extracted content compared byte-identical with
//! cmp(1). The forward direction (OpenSSL-created → Windows-extracted)
//! is automated in this file.

#![cfg(windows)]

use signet::cms_extract::{ExtractError, extract_encapsulated};
use signet::cms_sign::SyntheticSigner;

/// Minimal base64 decoder for the embedded fixture — no new dependency.
fn base64_decode(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0u32;
    for byte in text.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        };
        acc = (acc << 6) | value as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

/// Encapsulated CMS generated once with OpenSSL 3.x over the fixed
/// content below (RSA-2048 synthetic signer, SHA-256, `-nodetach`).
const OPENSSL_ENCAPSULATED_B64: &str = concat!(
    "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",
    "ULWRMXmk7QDh9C+/omsdhAniEAkLmg==",
);
/// Exact plaintext carried inside the fixture above.
const OPENSSL_CONTENT: &[u8] = b"signet multi-signer c05 evidence content";

/// C01 round-trip: platform-signed encapsulated bytes extract
/// byte-for-byte — binary content including NULs and high bytes is
/// never normalized or transcoded.
#[test]
fn encapsulated_round_trips_byte_for_byte() {
    let mut content = vec![0u8; 256];
    for (index, byte) in content.iter_mut().enumerate() {
        *byte = index as u8; // every byte value including 0x00 and 0xff
    }
    let cms = SyntheticSigner::generate()
        .expect("signer")
        .sign_encapsulated(&content)
        .expect("encapsulated signs");
    let extracted = extract_encapsulated(&cms).expect("extracts");
    assert_eq!(
        extracted, content,
        "byte-for-byte fidelity across all 256 byte values"
    );
}

/// C01 forward interoperability: an OpenSSL-created encapsulated CMS
/// extracts byte-exactly through the Windows platform decoder.
#[test]
fn openssl_encapsulated_extracts_exactly() {
    let cms = base64_decode(OPENSSL_ENCAPSULATED_B64);
    let extracted = extract_encapsulated(&cms).expect("openssl fixture extracts");
    assert_eq!(
        extracted, OPENSSL_CONTENT,
        "independent tool agreement on exact bytes"
    );
}

/// Detached and malformed inputs reject closed — extraction never
/// guesses at content that is not there.
#[test]
fn detached_and_malformed_reject() {
    let content = b"detached content";
    let detached = SyntheticSigner::generate()
        .expect("signer")
        .sign_detached(&[content])
        .expect("signs");
    assert_eq!(
        extract_encapsulated(&detached).err().map(|e| e.reason()),
        Some("cms-not-encapsulated"),
        "a detached signature carries no content — extraction refuses rather than inventing"
    );
    assert_eq!(
        extract_encapsulated(b"garbage").err().map(|e| e.reason()),
        Some("cms-malformed")
    );
    assert_eq!(
        extract_encapsulated(&[]).err().map(|e| e.reason()),
        Some("cms-malformed")
    );
    let _ = ExtractError::UnsupportedType;
}

/// C07: extraction composed with publish never overwrites, never
/// escapes — the safety contract is structural: extraction is pure
/// memory, publish owns every filesystem decision.
#[test]
fn extraction_publish_never_overwrites_or_escapes() {
    let content = b"publish safety content";
    let cms = SyntheticSigner::generate()
        .expect("signer")
        .sign_encapsulated(content)
        .expect("signs");
    let extracted = extract_encapsulated(&cms).expect("extracts");

    let base = std::env::temp_dir().join(format!(
        "signet-c07-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&base).unwrap();

    // 1. Happy path: new destination publishes exactly the extracted bytes.
    let target = base.join("extracted.bin");
    signet::publish::publish_new_file(&target, &extracted).expect("publishes");
    assert_eq!(std::fs::read(&target).unwrap(), extracted);

    // 2. Existing destination: collision, no overwrite — original intact.
    let before = std::fs::read(&target).unwrap();
    let error =
        signet::publish::publish_new_file(&target, b"different bytes").expect_err("must refuse");
    assert_eq!(error.reason, "destination-exists");
    assert_eq!(
        std::fs::read(&target).unwrap(),
        before,
        "original bytes untouched"
    );

    // 3. Traversal escapes reject before any write — no file appears.
    let traversal = base.join("..").join("escape-probe.bin");
    let error = signet::publish::publish_new_file(&traversal, &extracted)
        .expect_err("traversal must refuse");
    assert_ne!(error.reason, "destination-exists");
    assert!(
        !base.parent().unwrap().join("escape-probe.bin").exists(),
        "no filesystem escape artifact"
    );

    // 4. Structural honesty: extraction module holds no path at all —
    // filesystem decisions cannot leak into it.
    let source =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/cms_extract.rs"))
            .unwrap();
    assert!(
        !source.contains("std::fs::"),
        "extraction performs no filesystem IO"
    );
    assert!(
        !source.contains("Path"),
        "extraction never sees a destination path"
    );

    let _ = std::fs::remove_dir_all(&base);
}
