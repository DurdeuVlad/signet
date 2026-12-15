//! RFC 3161 timestamp-token validation (slice 03.02): a timestamp is
//! evidence only when every layer validates — token signature through
//! the platform verifier, imprint binding to the exact data, nonce
//! echoing the request, and the signer authorized as a TSA. Any missing
//! or wrong layer rejects; there is no partial timestamp.

#![cfg(windows)]

use serde::Serialize;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimestampValidationError {
    /// Token bytes are not a decodable signed CMS at all.
    TokenMalformed,
    /// Platform verification failed — bad signature or imprint mismatch
    /// against the supplied data.
    SignatureOrImprintInvalid,
    /// The response carries no nonce but the request demanded one, or
    /// the echoed nonce differs from the request nonce.
    NonceMismatch,
    /// The signer certificate is not in the authorized-TSA set.
    TsaUnauthorized,
}

impl TimestampValidationError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::TokenMalformed => "timestamp-token-malformed",
            Self::SignatureOrImprintInvalid => "timestamp-signature-or-imprint-invalid",
            Self::NonceMismatch => "timestamp-nonce-mismatch",
            Self::TsaUnauthorized => "timestamp-tsa-unauthorized",
        }
    }
}

#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct TimestampValidation {
    pub signer_sha256: String,
    pub imprint_matches_data: bool,
    pub nonce_matches_request: bool,
    /// Signing time as displayed in the token — informational only,
    /// never evidence of correctness by itself.
    pub gen_time_present: bool,
}

/// Minimal DER TLV walker — length-definite form only, which is all a
/// well-formed TSTInfo uses. Returns (tag, content-byte-range) pairs of
/// the top-level sequence's children. Malformed lengths fail closed.
fn der_children(sequence: &[u8]) -> Option<Vec<(u8, std::ops::Range<usize>)>> {
    fn read_len(bytes: &[u8], at: usize) -> Option<(usize, usize)> {
        let first = *bytes.get(at)?;
        if first < 0x80 {
            return Some((first as usize, at + 1));
        }
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 4 {
            return None;
        }
        let mut length = 0usize;
        for i in 0..count {
            length = length.checked_mul(256)? + *bytes.get(at + 1 + i)? as usize;
        }
        Some((length, at + 1 + count))
    }
    // Unwrap one SEQUENCE envelope.
    if sequence.first() != Some(&0x30) {
        return None;
    }
    let (total, mut cursor) = read_len(sequence, 1)?;
    let end = cursor.checked_add(total)?;
    if end > sequence.len() {
        return None;
    }
    let mut children = Vec::new();
    while cursor < end {
        let tag = *sequence.get(cursor)?;
        let (length, content_start) = read_len(sequence, cursor + 1)?;
        let content_end = content_start.checked_add(length)?;
        if content_end > end {
            return None;
        }
        children.push((tag, content_start..content_end));
        cursor = content_end;
    }
    Some(children)
}

/// Extract the nonce INTEGER content bytes from a TSTInfo structure:
/// the first INTEGER strictly after the generalized-time element.
/// Absent nonce yields None inside Some (distinct from malformed — the
/// field is OPTIONAL in RFC 3161).
fn tstinfo_nonce(tstinfo: &[u8]) -> Option<Option<Vec<u8>>> {
    let children = der_children(tstinfo)?;
    let mut seen_time = false;
    for (tag, range) in &children {
        if *tag == 0x18 {
            seen_time = true;
            continue;
        }
        if seen_time && *tag == 0x02 {
            return Some(Some(tstinfo[range.clone()].to_vec()));
        }
    }
    Some(None)
}

/// Validate a timestamp token against the data it claims to timestamp.
/// `expected_nonce`: when the request carried a nonce, the response
/// MUST echo it — pass it here; pass None only for nonce-less requests.
/// `authorized_tsas`: SHA-256 fingerprints (hex) of certificates
/// authorized to act as timestamp authorities — empty means no TSA is
/// authorized, so everything rejects.
pub fn validate_timestamp_token(
    token: &[u8],
    data: &[u8],
    expected_nonce: Option<&[u8]>,
    authorized_tsas: &[String],
) -> Result<TimestampValidation, TimestampValidationError> {
    use sha2::Digest as _;
    use windows_sys::Win32::Security::Cryptography::{
        CertFreeCertificateContext, CryptVerifyTimeStampSignature,
    };
    if token.is_empty() || token.len() > 1024 * 1024 || data.len() > 64 * 1024 * 1024 {
        return Err(TimestampValidationError::TokenMalformed);
    }
    // Platform verification: signature validity AND imprint binding to
    // the exact data bytes — the API compares internally when pbData is
    // supplied.
    let mut signer: *mut windows_sys::Win32::Security::Cryptography::CERT_CONTEXT =
        std::ptr::null_mut();
    // ppTsContext is NOT optional per the API contract — passing null
    // fails with ERROR_INVALID_PARAMETER before any verification.
    let mut ts_context: *mut windows_sys::Win32::Security::Cryptography::CRYPT_TIMESTAMP_CONTEXT =
        std::ptr::null_mut();
    let verified = unsafe {
        CryptVerifyTimeStampSignature(
            token.as_ptr(),
            token.len() as u32,
            data.as_ptr(),
            data.len() as u32,
            std::ptr::null_mut(),
            &mut ts_context,
            &mut signer,
            std::ptr::null_mut(),
        )
    };
    if !ts_context.is_null() {
        unsafe {
            windows_sys::Win32::Security::Cryptography::CryptMemFree(ts_context as *const _);
        }
    }
    if verified == 0 || signer.is_null() {
        return Err(TimestampValidationError::SignatureOrImprintInvalid);
    }
    let signer_der = unsafe {
        let context = &*signer;
        std::slice::from_raw_parts(context.pbCertEncoded, context.cbCertEncoded as usize).to_vec()
    };
    unsafe {
        CertFreeCertificateContext(signer);
    }
    let signer_sha256 = format!("{:x}", sha2::Sha256::digest(&signer_der));
    if !authorized_tsas.iter().any(|fp| fp == &signer_sha256) {
        return Err(TimestampValidationError::TsaUnauthorized);
    }
    // Nonce validation: extract the encapsulated TSTInfo through the
    // platform CMS decoder, then DER-walk for the nonce field.
    let tstinfo = extract_signed_content(token).ok_or(TimestampValidationError::TokenMalformed)?;
    let token_nonce = tstinfo_nonce(&tstinfo).ok_or(TimestampValidationError::TokenMalformed)?;
    let nonce_matches = match (expected_nonce, &token_nonce) {
        (None, _) => true,
        (Some(expected), Some(echoed)) => {
            // INTEGER content may carry a leading zero padding byte —
            // compare after stripping at most one leading zero.
            fn stripped(bytes: &[u8]) -> &[u8] {
                if bytes.len() > 1 && bytes[0] == 0 {
                    &bytes[1..]
                } else {
                    bytes
                }
            }
            stripped(expected) == stripped(echoed)
        }
        (Some(_), None) => false,
    };
    if !nonce_matches {
        return Err(TimestampValidationError::NonceMismatch);
    }
    let gen_time_present = der_children(&tstinfo)
        .map(|children| children.iter().any(|(tag, _)| *tag == 0x18))
        .unwrap_or(false);
    Ok(TimestampValidation {
        signer_sha256,
        imprint_matches_data: true,
        nonce_matches_request: true,
        gen_time_present,
    })
}

/// Extract the encapsulated content of a signed CMS through the platform
/// decoder — the TSTInfo bytes for a timestamp token.
fn extract_signed_content(cms: &[u8]) -> Option<Vec<u8>> {
    use windows_sys::Win32::Security::Cryptography::{
        CMSG_CONTENT_PARAM, CryptMsgClose, CryptMsgGetParam, CryptMsgOpenToDecode, CryptMsgUpdate,
        PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
    };
    let message = unsafe {
        CryptMsgOpenToDecode(
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            0,
            0,
            0usize,
            std::ptr::null(),
            std::ptr::null_mut(),
        )
    };
    if message.is_null() {
        return None;
    }
    let updated = unsafe { CryptMsgUpdate(message, cms.as_ptr(), cms.len() as u32, 1) };
    if updated == 0 {
        unsafe {
            CryptMsgClose(message);
        }
        return None;
    }
    let mut size = 0u32;
    let sized = unsafe {
        CryptMsgGetParam(
            message,
            CMSG_CONTENT_PARAM,
            0,
            std::ptr::null_mut(),
            &mut size,
        )
    };
    if sized == 0 || size == 0 || size > 1024 * 1024 {
        unsafe {
            CryptMsgClose(message);
        }
        return None;
    }
    let mut content = vec![0u8; size as usize];
    let read = unsafe {
        CryptMsgGetParam(
            message,
            CMSG_CONTENT_PARAM,
            0,
            content.as_mut_ptr() as *mut _,
            &mut size,
        )
    };
    unsafe {
        CryptMsgClose(message);
    }
    if read == 0 {
        return None;
    }
    content.truncate(size as usize);
    Some(content)
}
