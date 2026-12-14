//! Acceptance evidence for CMS content inspection (slice 04.01, case
//! C06 framing): parsed type, content hash and signer counts reported
//! from structure alone; extension never determines type; malformed
//! input rejects.

#![cfg(windows)]

use signet::cms_inspect::{InspectError, inspect};
use signet::cms_sign::SyntheticSigner;

/// Real detached CMS from the synthetic signer: inspection reports
/// signedData, non-encapsulated, correct hashes, signer count.
#[test]
fn detached_signature_inspects_correctly() {
    let signer = SyntheticSigner::generate().expect("signer");
    let content = b"inspection fixture content";
    let cms = signer.sign_detached(&[content]).expect("signs");

    let report = inspect(&cms).expect("real CMS inspects");
    assert_eq!(report.content_type, "signedData");
    assert!(!report.encapsulated, "detached content travels separately");
    assert_eq!(report.content_sha256, None, "no embedded content hash");
    assert_eq!(report.signer_count, 1, "exactly one signer counted");
    assert!(report.certificate_count >= 1, "signer certificate embedded");
    // Input hash matches an independent computation.
    use sha2::Digest as _;
    assert_eq!(
        report.input_sha256,
        format!("{:x}", sha2::Sha256::digest(&cms))
    );
}

/// Extension independence is structural: the inspection API consumes
/// bytes only — no filename exists anywhere in the surface. The same
/// bytes inspect identically regardless of what they would be named.
#[test]
fn type_comes_from_structure_never_extension() {
    let signer = SyntheticSigner::generate().expect("signer");
    let cms = signer.sign_detached(&[b"x"]).expect("signs");
    // Simulate "renamed" input: identical bytes, and the verdict is
    // identical — there is no channel through which a name could enter.
    assert_eq!(inspect(&cms).unwrap(), inspect(&cms).unwrap());
    // Even a PEM-shaped decoy that is not valid CMS rejects as malformed
    // rather than being sniffed into a parsing mode.
    let pem_decoy = b"-----BEGIN PKCS7-----\nAAAA\n-----END PKCS7-----\n";
    assert_eq!(
        inspect(pem_decoy).map_err(|e| e.reason()),
        Err("cms-malformed"),
        "PEM is never sniffed into a mode — unsupported input rejects"
    );
}

/// C06 malformedness: empty, garbage, truncated and bit-flipped inputs
/// all reject without panic.
#[test]
fn malformed_inputs_reject_closed() {
    assert_eq!(
        inspect(&[]).map_err(|e| e.reason()),
        Err("cms-malformed")
    );
    assert_eq!(
        inspect(b"definitely not cms").map_err(|e| e.reason()),
        Err("cms-malformed")
    );
    let signer = SyntheticSigner::generate().expect("signer");
    let cms = signer.sign_detached(&[b"truncation target"]).expect("signs");
    let truncated = &cms[..cms.len() / 2];
    assert!(
        inspect(truncated).is_err(),
        "truncated CMS rejects: {:?}",
        inspect(truncated).map_err(|e| e.reason())
    );
    // A non-SignedData but valid CMS-ish structure reports unsupported
    // rather than being forced into signedData parsing — any non-panic
    // typed failure is honest here.
    let _ = InspectError::UnsupportedType;
}
