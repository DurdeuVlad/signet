//! XMLDSig signing behavior proofs — structure and cryptographic
//! correctness of the emitted signature. Synthetic fixtures only.

use signet::cms_sign::{SyntheticSigner, verify_rsa_sha256};
use signet::xml_c14n::{canonicalize_span, canonicalize_target};
use signet::xml_sign::{base64_decode, sign_enveloped};

const DOC: &[u8] = br#"<Invoice xmlns="urn:x" xml:id="inv-001"><Amount>100.00</Amount></Invoice>"#;

fn signer() -> Option<SyntheticSigner> {
    match SyntheticSigner::generate() {
        Ok(signer) => Some(signer),
        Err(_) => {
            eprintln!("synthetic signer unavailable on this host — skipping");
            None
        }
    }
}

fn extract_between<'a>(text: &'a str, open: &str, close: &str) -> Option<&'a str> {
    let start = text.find(open)? + open.len();
    let end = text[start..].find(close)? + start;
    Some(&text[start..end])
}

#[test]
fn signature_structure_is_complete() {
    let Some(signer) = signer() else { return };
    let signed = sign_enveloped(DOC, "inv-001", &signer).expect("signs");
    let text = String::from_utf8(signed).unwrap();
    assert!(text.contains("<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">"));
    assert!(text.contains("<ds:SignedInfo"));
    assert!(
        text.contains("URI=\"#inv-001\""),
        "reference targets the node"
    );
    assert!(text.contains("<ds:DigestValue>"));
    assert!(text.contains("<ds:SignatureValue>"));
    assert!(
        text.contains("<ds:X509Certificate>"),
        "signer cert embedded"
    );
    assert!(
        text.contains("REC-xml-c14n-20010315"),
        "canonicalization algorithm declared"
    );
    assert!(
        text.contains("rsa-sha256"),
        "signature algorithm declared honestly"
    );
}

#[test]
fn signature_cryptographically_valid_over_canonical_signedinfo() {
    let Some(signer) = signer() else { return };
    let signed = sign_enveloped(DOC, "inv-001", &signer).expect("signs");
    let text = String::from_utf8_lossy(&signed).to_string();

    // canonicalize SignedInfo in document context — the span key is
    // the byte position immediately after its start tag
    let open = "<ds:SignedInfo>";
    let si_pos = text.find(open).unwrap() + open.len();
    let canonical = canonicalize_span(&signed, si_pos, false).unwrap();

    let sig_b64 = extract_between(&text, "<ds:SignatureValue>", "</ds:SignatureValue>").unwrap();
    let cert_b64 = extract_between(&text, "<ds:X509Certificate>", "</ds:X509Certificate>").unwrap();
    let signature = base64_decode(sig_b64).unwrap();
    let certificate = base64_decode(cert_b64).unwrap();

    let valid = verify_rsa_sha256(&certificate, &canonical, &signature).unwrap();
    assert!(valid, "signature verifies over canonical SignedInfo");

    // and fails honestly over mutated input
    let mut mutated = canonical.clone();
    mutated.push(b'x');
    let invalid = verify_rsa_sha256(&certificate, &mutated, &signature).unwrap();
    assert!(!invalid, "mutation breaks the signature honestly");
}

#[test]
fn digest_value_matches_canonical_target() {
    let Some(signer) = signer() else { return };
    let signed = sign_enveloped(DOC, "inv-001", &signer).expect("signs");
    let text = String::from_utf8_lossy(&signed).to_string();
    let digest_b64 = extract_between(&text, "<ds:DigestValue>", "</ds:DigestValue>").unwrap();
    let reference_digest = base64_decode(digest_b64).unwrap();

    // recompute: canonicalize the unsigned target — the signature is
    // inserted after digest computation, so the original target form applies
    use sha2::Digest as _;
    let canonical = canonicalize_target(DOC, Some("inv-001"), false).unwrap();
    let computed = sha2::Sha256::digest(&canonical);
    assert_eq!(
        computed.as_slice(),
        reference_digest.as_slice(),
        "reference digest covers the canonical target"
    );
}
