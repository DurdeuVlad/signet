//! Acceptance evidence for CMS preview (slice 04.01): parsed type,
//! content hash and signer identifiers reported offline; extension never
//! determines type; malformed input and write-without-destination reject.

#![cfg(windows)]

use signet::cms_preview::{CMS_OPERATIONS, preview_cms};
use signet::cms_sign::SyntheticSigner;

/// Encapsulated CMS fixture generated once with OpenSSL over the fixed
/// content below (RSA-2048 synthetic signer, SHA-256, `-nodetach`) —
/// the same artifact family the extraction evidence uses.
const OPENSSL_ENCAPSULATED_B64: &str = concat!(
    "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",
    "ULWRMXmk7QDh9C+/omsdhAniEAkLmg==",
);
const OPENSSL_CONTENT: &[u8] = b"signet multi-signer c05 evidence content";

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

fn detached_fixture(content: &[u8]) -> Vec<u8> {
    SyntheticSigner::generate()
        .expect("signer")
        .sign_detached(&[content])
        .expect("signs")
}

/// The preview reports parsed structure — type, hashes, signer count,
// signer fingerprints — entirely offline.
#[test]
fn preview_reports_parsed_structure_offline() {
    let content = b"preview subject bytes";
    let cms = detached_fixture(content);
    let preview = preview_cms(&cms, "verify", None).expect("previews");
    assert_eq!(preview.content_type, "signedData");
    assert!(!preview.encapsulated);
    assert_eq!(
        preview.content_sha256, None,
        "detached input carries no embedded content hash"
    );
    assert_eq!(preview.signer_count, 1);
    assert_eq!(
        preview.signer_fingerprints.len(),
        1,
        "one fingerprint per signer"
    );
    assert_eq!(preview.signer_fingerprints[0].len(), 64);
    use sha2::Digest as _;
    assert_eq!(
        preview.input_sha256,
        format!("{:x}", sha2::Sha256::digest(&cms))
    );
    // Structural side-effect impossibility — the false-attestation fields.
    assert!(!preview.network_contacted);
    assert!(!preview.token_accessed);
    assert!(!preview.write_performed);
}

/// Encapsulated input additionally reports the embedded content hash.
#[test]
fn encapsulated_preview_reports_content_hash() {
    let cms = base64_decode(OPENSSL_ENCAPSULATED_B64);
    let preview = preview_cms(&cms, "extract", Some("out.bin")).expect("previews");
    assert!(preview.encapsulated);
    use sha2::Digest as _;
    assert_eq!(
        preview.content_sha256.as_deref(),
        Some(format!("{:x}", sha2::Sha256::digest(OPENSSL_CONTENT)).as_str()),
        "content hash is the exact embedded bytes hash"
    );
}

/// Write operations without a destination reject before parsing;
/// verification rejects an unexpected destination. This is the plan-level
/// write-without-destination contract of C07.
#[test]
fn write_without_destination_rejected() {
    let cms = detached_fixture(b"x");
    for write_op in ["sign", "extract", "cosign", "countersign"] {
        let error = preview_cms(&cms, write_op, None).expect_err("must reject");
        assert_eq!(
            error.reason(),
            "write-requires-destination",
            "op {write_op}"
        );
        // With a destination the same operation validates.
        preview_cms(&cms, write_op, Some("out.bin")).expect("destination satisfies");
    }
    let error = preview_cms(&cms, "verify", Some("out.bin")).expect_err("must reject");
    assert_eq!(error.reason(), "verify-is-read-only");
    let error = preview_cms(&cms, "transmute", None).expect_err("unknown op");
    assert_eq!(error.reason(), "unsupported-cms-operation");
    assert_eq!(CMS_OPERATIONS.len(), 5);
}

/// Malformed input rejects typed; extension never enters the API —
/// proven structurally: the service signature takes bytes, not paths.
#[test]
fn malformed_rejects_and_extension_is_structurally_irrelevant() {
    let error = preview_cms(b"not a cms at all", "verify", None).expect_err("malformed");
    assert_eq!(error.reason(), "cms-malformed");
    let error = preview_cms(&[], "verify", None).expect_err("empty");
    assert_eq!(error.reason(), "cms-malformed");
    // Structural proof: no path or filename parameter exists anywhere in
    // the module surface — extension-based type inference is impossible.
    let source =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/cms_preview.rs"))
            .unwrap();
    assert!(
        !source.contains(".extension("),
        "no extension-based dispatch logic"
    );
    assert!(
        !source.contains("Path"),
        "no filesystem paths in the preview service"
    );
    assert!(
        !source.contains("std::fs"),
        "no filesystem access in the preview service"
    );
}
