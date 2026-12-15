//! XMLDSig enveloped signature verification (slice 05.03 mechanism proof).
//!
//! Verification recomputes the canonical form of the referenced element
//! with the Signature subtree excluded (enveloped transform), compares
//! the reference digest, canonicalizes the SignedInfo exactly as it
//! appears in the document, and verifies the RSA signature against the
//! embedded certificate's public key. Reports are separated honestly:
//! digest coverage, signature cryptographic validity and certificate
//! presence are independent facts — trust is never implied.

use crate::cms_sign::verify_rsa_sha256;
use crate::xml_c14n::canonicalize_target;
use crate::xml_sign::{XmlSignError, base64_decode};
use quick_xml::events::Event;
use quick_xml::reader::Reader;
use serde::Serialize;
use sha2::Digest as _;

#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct XmlVerification {
    pub reference_uri: String,
    /// Whether the canonicalized referenced content matches the
    /// reference digest — the coverage proof.
    pub digest_matches: bool,
    /// Whether the RSA signature over the canonical SignedInfo verifies
    /// against the embedded certificate — the cryptographic proof.
    pub signature_valid: bool,
    /// SHA-256 fingerprint of the embedded signer certificate, hex.
    pub signer_cert_sha256: String,
    /// Honest scoping: mechanism-level verification only.
    pub trust: &'static str,
}

struct SignedParts {
    reference_uri: String,
    digest_value: String,
    signature_value: String,
    certificate: String,
    signed_info_start: usize,
    signed_info_end: usize,
}

/// Extract the XMLDSig parts textually — positions are byte offsets of
/// the SignedInfo element span in the original document, required for
/// bit-exact canonicalization.
fn extract_parts(xml: &[u8]) -> Result<SignedParts, XmlSignError> {
    let text = std::str::from_utf8(xml).map_err(|_| XmlSignError::Structure)?;
    let mut reader = Reader::from_str(text);
    let mut parts = SignedParts {
        reference_uri: String::new(),
        digest_value: String::new(),
        signature_value: String::new(),
        certificate: String::new(),
        signed_info_start: 0,
        signed_info_end: 0,
    };
    let mut capture: Option<&'static str> = None;
    let mut in_signed_info = false;
    loop {
        let event = reader.read_event().map_err(|_| XmlSignError::Structure)?;
        match event {
            Event::Start(e) | Event::Empty(e) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).to_string();
                let local = name.rsplit(':').next().unwrap_or(&name);
                match local {
                    "SignedInfo" => {
                        in_signed_info = true;
                        // buffer_position is just past the start tag's `>`;
                        // the element's `<` is the closest preceding
                        // occurrence of the tag open in the original text.
                        let tag_end = reader.buffer_position() as usize;
                        let needle = format!("<{name}");
                        parts.signed_info_start = text[..tag_end]
                            .rfind(&needle)
                            .unwrap_or(tag_end.saturating_sub(needle.len()));
                    }
                    "Reference" => {
                        for attr in e.attributes().flatten() {
                            if attr.key.as_ref() == b"URI" {
                                parts.reference_uri = attr
                                    .decode_and_unescape_value(reader.decoder())
                                    .map_err(|_| XmlSignError::Structure)?
                                    .to_string();
                            }
                        }
                        capture = None;
                    }
                    "DigestValue" => capture = Some("digest"),
                    "SignatureValue" => capture = Some("signature"),
                    "X509Certificate" => capture = Some("certificate"),
                    _ => {}
                }
            }
            Event::Text(e) => {
                if let Some(which) = capture {
                    let value = e.decode().map_err(|_| XmlSignError::Structure)?.to_string();
                    match which {
                        "digest" => parts.digest_value = value,
                        "signature" => parts.signature_value = value,
                        "certificate" => parts.certificate = value,
                        _ => {}
                    }
                    capture = None;
                }
            }
            Event::End(e) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).to_string();
                let local = name.rsplit(':').next().unwrap_or(&name);
                if local == "SignedInfo" && in_signed_info {
                    parts.signed_info_end = reader.buffer_position() as usize;
                    // do NOT break — SignatureValue and KeyInfo follow
                    // SignedInfo in document order and still need capture
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }
    if parts.reference_uri.is_empty()
        || parts.digest_value.is_empty()
        || parts.signature_value.is_empty()
        || parts.certificate.is_empty()
        || parts.signed_info_end <= parts.signed_info_start
    {
        return Err(XmlSignError::Structure);
    }
    Ok(parts)
}

/// Verify the enveloped XMLDSig signature in `xml`. Read-only: performs
/// no I/O, no network, no writes.
pub fn verify_enveloped(xml: &[u8]) -> Result<XmlVerification, XmlSignError> {
    let parts = extract_parts(xml)?;
    let target_id = parts
        .reference_uri
        .strip_prefix('#')
        .ok_or(XmlSignError::Structure)?;

    // coverage: canonicalize the referenced element with the enveloped
    // transform (Signature subtree skipped) and compare digests
    let canonical = canonicalize_target(xml, Some(target_id), true)
        .map_err(|_| XmlSignError::Canonicalization)?;
    let digest = sha2::Sha256::digest(&canonical);
    let reference_digest = base64_decode(&parts.digest_value)?;
    let digest_matches = digest.as_slice() == reference_digest.as_slice();

    // signature: canonicalize the exact SignedInfo slice and verify
    let signed_info_slice = &xml[parts.signed_info_start..parts.signed_info_end];
    let signed_info_canonical = canonicalize_target(signed_info_slice, None, false)
        .map_err(|_| XmlSignError::Canonicalization)?;
    let signature = base64_decode(&parts.signature_value)?;
    let certificate = base64_decode(&parts.certificate)?;
    let signature_valid =
        verify_rsa_sha256(&certificate, &signed_info_canonical, &signature).unwrap_or(false);

    let signer_cert_sha256 = format!("{:x}", sha2::Sha256::digest(&certificate));
    Ok(XmlVerification {
        reference_uri: parts.reference_uri,
        digest_matches,
        signature_valid,
        signer_cert_sha256,
        trust: "mechanism-only-no-trust-established",
    })
}
