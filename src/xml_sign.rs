//! XMLDSig enveloped signing and verification over the bounded input
//! profile (slice 05.03/05.04 mechanism proof).
//!
//! Honest scope: this module proves the mechanism — canonicalization,
//! digest binding, RSA signature production and verification — against
//! synthetic certificates. It claims no recipient interoperability:
//! the profile gate in rust-specs/05-xml.md stays closed until fixture
//! evidence establishes exact recipient rules. Verification reports
//! cryptographic integrity and certificate presence separately; trust
//! is never implied.
//!
//! Profile fixed for the mechanism proof:
//! - CanonicalizationMethod: XML C14N 1.0 inclusive, without comments
//! - SignatureMethod: rsa-sha256 (RSASSA-PKCS1-v1_5)
//! - DigestMethod: sha256
//! - Transforms: enveloped-signature then C14N
//! - exactly one Reference, fragment-only URI

use crate::cms_sign::SyntheticSigner;
use crate::xml_c14n::canonicalize_target;
use crate::xml_inspect::{XmlInspectError, inspect_target};
use quick_xml::events::Event;
use quick_xml::reader::Reader;
use sha2::Digest as _;

pub const XMLDSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
pub const C14N_ALG: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
pub const RSA_SHA256_ALG: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
pub const SHA256_ALG: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
pub const ENVELOPED_ALG: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum XmlSignError {
    Inspect(XmlInspectError),
    Canonicalization,
    Crypto,
    /// The target element position could not be determined textually.
    TargetPosition,
    /// Signed document structural expectations failed.
    Structure,
}

impl XmlSignError {
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Inspect(e) => e.reason(),
            Self::Canonicalization => "xml-canonicalization-failed",
            Self::Crypto => "xml-crypto-failed",
            Self::TargetPosition => "xml-target-position-failed",
            Self::Structure => "xml-structure-invalid",
        }
    }
}

/// Minimal base64 (RFC 4648, no line wrapping) — the XMLDSig text encoding.
pub fn base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[(n >> 6) as usize & 63] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[n as usize & 63] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub fn base64_decode(text: &str) -> Result<Vec<u8>, XmlSignError> {
    let mut values = [0u8; 256];
    for (i, b) in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        .iter()
        .enumerate()
    {
        values[*b as usize] = i as u8;
    }
    let clean: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(4) {
        return Err(XmlSignError::Structure);
    }
    let mut out = Vec::new();
    for chunk in clean.chunks(4) {
        let mut n = 0u32;
        let mut pad = 0;
        for (i, &b) in chunk.iter().enumerate() {
            if b == b'=' {
                pad += 1;
            } else if pad > 0 || !chunk_valid(b) {
                return Err(XmlSignError::Structure);
            }
            let v = if b == b'=' {
                0
            } else {
                values[b as usize] as u32
            };
            n |= v << (18 - 6 * i);
        }
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Ok(out)
}

fn chunk_valid(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'+' || b == b'/'
}

/// Locate the byte range of the end tag of the unique element bearing
/// `target_id` — the insertion point for the enveloped Signature.
fn target_end_position(xml: &[u8], target_id: &str) -> Option<usize> {
    let text = std::str::from_utf8(xml).ok()?;
    let mut reader = Reader::from_str(text);
    let mut depth = 0usize;
    let mut target_depth = None;
    loop {
        let event = reader.read_event().ok()?;
        match event {
            Event::Start(e) => {
                depth += 1;
                if target_depth.is_none() {
                    for attr in e.attributes().flatten() {
                        let key = String::from_utf8_lossy(attr.key.as_ref()).to_string();
                        if matches!(key.as_str(), "id" | "Id" | "ID" | "xml:id")
                            && attr.decode_and_unescape_value(reader.decoder()).ok()? == target_id
                        {
                            target_depth = Some(depth);
                        }
                    }
                }
            }
            Event::Empty(_) => {}
            Event::End(_) => {
                if target_depth == Some(depth) {
                    // position of this end tag's '<' in the input
                    let pos = reader.buffer_position() as usize;
                    // the end tag text itself starts at pos - len(tag)
                    return find_end_tag_start(xml, pos);
                }
                depth = depth.saturating_sub(1);
            }
            Event::Eof => return None,
            _ => {}
        }
    }
}

fn find_end_tag_start(xml: &[u8], after: usize) -> Option<usize> {
    // scan backwards from `after` for the '<' beginning this end tag
    let window = &xml[..after.min(xml.len())];
    window.iter().rposition(|&b| b == b'<')
}

/// Sign the unique element bearing `target_id` with an enveloped
/// XMLDSig signature using `signer`. Returns the signed document.
pub fn sign_enveloped(
    xml: &[u8],
    target_id: &str,
    signer: &SyntheticSigner,
) -> Result<Vec<u8>, XmlSignError> {
    // bounded validation first — reuse the inspection profile
    inspect_target(xml, target_id).map_err(XmlSignError::Inspect)?;

    let canonical = canonicalize_target(xml, Some(target_id), false)
        .map_err(|_| XmlSignError::Canonicalization)?;
    let digest = sha2::Sha256::digest(&canonical);

    let signed_info = format!(
        "<SignedInfo xmlns=\"{XMLDSIG_NS}\"><CanonicalizationMethod Algorithm=\"{C14N_ALG}\"/><SignatureMethod Algorithm=\"{RSA_SHA256_ALG}\"/><Reference URI=\"#{target_id}\"><Transforms><Transform Algorithm=\"{ENVELOPED_ALG}\"/><Transform Algorithm=\"{C14N_ALG}\"/></Transforms><DigestMethod Algorithm=\"{SHA256_ALG}\"/><DigestValue>{}</DigestValue></Reference></SignedInfo>",
        base64_encode(&digest)
    );
    let signed_info_canonical = canonicalize_target(signed_info.as_bytes(), None, false)
        .map_err(|_| XmlSignError::Canonicalization)?;
    let signature_value = signer
        .sign_rsa_sha256(&signed_info_canonical)
        .map_err(|_| XmlSignError::Crypto)?;
    let certificate = signer.certificate_der().map_err(|_| XmlSignError::Crypto)?;

    let signature_xml = format!(
        "<Signature xmlns=\"{XMLDSIG_NS}\">{signed_info}<SignatureValue>{}</SignatureValue><KeyInfo><X509Data><X509Certificate>{}</X509Certificate></X509Data></KeyInfo></Signature>",
        base64_encode(&signature_value),
        base64_encode(&certificate)
    );

    let end = target_end_position(xml, target_id).ok_or(XmlSignError::TargetPosition)?;
    let mut out = Vec::with_capacity(xml.len() + signature_xml.len());
    out.extend_from_slice(&xml[..end]);
    out.extend_from_slice(signature_xml.as_bytes());
    out.extend_from_slice(&xml[end..]);
    Ok(out)
}
