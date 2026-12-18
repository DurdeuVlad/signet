//! Token-keyed CMS SignedData construction (slice 08/12 bridge): a
//! detached `sign_detached` equivalent whose signature comes from the
//! signing port — the token — instead of a CAPI key. The envelope is
//! assembled byte-exactly per RFC 5652 in-process; the only thing the
//! token contributes is the raw RSA signature over the correct
//! signedAttrs encoding. No private material ever appears here: the
//! signing input leaves, signature bytes return, nothing else.
//!
//! Correctness contract (the parts verifiers actually check): signed
//! attributes are signed in their SET OF wrapping (tag 0x31) while the
//! SignerInfo carries them under the implicit [0] tag (0xA0); attribute
//! order inside the SET is DER canonical sorting of full encodings; the
//! messageDigest attribute matches the detached content exactly; sid is
//! issuerAndSerialNumber extracted byte-exactly from the signer
//! certificate — never reparsed or reconstructed semantically.

#![cfg(windows)]

use sha2::{Digest, Sha256};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CmsTokenError {
    /// The certificate DER could not be decoded for issuer/serial —
    /// sid extraction is impossible, nothing is emitted.
    CertificateUndecodable,
    /// The signing port failed or refused — propagated outcome, never
    /// retried here.
    SigningFailed,
    /// The port's post-signing association does not match the intended
    /// certificate — emission refused rather than misbound.
    KeyMismatch,
}

impl CmsTokenError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::CertificateUndecodable => "certificate-undecodable",
            Self::SigningFailed => "signing-failed",
            Self::KeyMismatch => "key-mismatch",
        }
    }
}

// --- DER primitives -------------------------------------------------

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else {
        let bytes = len.to_be_bytes();
        let significant = bytes.iter().skip_while(|&&b| b == 0).count();
        let body = &bytes[bytes.len() - significant.max(1)..];
        let mut out = vec![0x80 | body.len() as u8];
        out.extend_from_slice(body);
        out
    }
}

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&der_len(body.len()));
    out.extend_from_slice(body);
    out
}

fn sequence(body: &[u8]) -> Vec<u8> {
    tlv(0x30, body)
}

fn set(body: &[u8]) -> Vec<u8> {
    tlv(0x31, body)
}

fn integer_zero_or_positive(bytes: &[u8]) -> Vec<u8> {
    // Minimal two's-complement: strip leading zeros, prepend one when the
    // high bit would otherwise read as negative.
    let stripped: &[u8] = {
        let mut s = bytes;
        while s.len() > 1 && s[0] == 0 {
            s = &s[1..];
        }
        s
    };
    let mut body = stripped.to_vec();
    if body[0] & 0x80 != 0 {
        body.insert(0, 0);
    }
    tlv(0x02, &body)
}

fn integer_small(value: u8) -> Vec<u8> {
    tlv(0x02, &[value])
}

fn null_params() -> Vec<u8> {
    vec![0x05, 0x00]
}

/// Fixed OID encodings — body bytes only (without tag/length).
mod oid {
    /// 1.2.840.113549.1.7.1 — id-data
    pub const DATA: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
    /// 1.2.840.113549.1.9.3 — contentType
    pub const CONTENT_TYPE: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03];
    /// 1.2.840.113549.1.9.4 — messageDigest
    pub const MESSAGE_DIGEST: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];
    /// 1.2.840.113549.1.9.5 — signingTime
    pub const SIGNING_TIME: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x05];
    /// 2.16.840.1.101.3.4.2.1 — sha256
    pub const SHA256: [u8; 9] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
    /// 1.2.840.113549.1.1.11 — sha256WithRSAEncryption
    pub const SHA256_WITH_RSA: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
    /// 1.2.840.113549.1.9.16.2.47 — signingCertificateV2 is NOT used;
    /// keeping the attribute set minimal and verifier-compatible.
    pub const _RESERVED: [u8; 0] = [];
}

fn oid_tlv(body: &[u8]) -> Vec<u8> {
    tlv(0x06, body)
}

fn algorithm_identifier(oid_body: &[u8]) -> Vec<u8> {
    let mut body = oid_tlv(oid_body);
    body.extend_from_slice(&null_params());
    sequence(&body)
}

fn utc_time(epoch_seconds: u64) -> Vec<u8> {
    // UTCTime YYMMDDHHMMSSZ — valid for years 1950..2049, sufficient for
    // any signing time this crate produces.
    let days = epoch_seconds / 86_400;
    let secs = epoch_seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    let text = format!(
        "{:02}{:02}{:02}{:02}{:02}{:02}Z",
        year % 100,
        month,
        day,
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    );
    tlv(0x17, text.as_bytes())
}

fn civil_from_days(days_since_epoch: u64) -> (u64, u64, u64) {
    // Howard Hinnant's civil-from-days algorithm.
    let z = days_since_epoch as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 456) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y } as u64, m as u64, d as u64)
}

fn attribute(oid_body: &[u8], value_tlv: &[u8]) -> Vec<u8> {
    let mut body = oid_tlv(oid_body);
    body.extend_from_slice(&set(value_tlv));
    sequence(&body)
}

/// The signed attributes for a detached payload: contentType=data,
/// messageDigest over the exact content bytes, signingTime now. Returns
/// (set_of_encoding_for_signing, implicit_field_encoding) — the two
/// distinct wrappings RFC 5652 requires.
pub fn build_signed_attrs(content_digest: &[u8; 32], signing_epoch: u64) -> (Vec<u8>, Vec<u8>) {
    let ct = attribute(&oid::CONTENT_TYPE, &oid_tlv(&oid::DATA));
    let md = attribute(&oid::MESSAGE_DIGEST, &tlv(0x04, content_digest));
    let st = attribute(&oid::SIGNING_TIME, &utc_time(signing_epoch));
    // DER canonical ordering: sort by full encoding bytes.
    let mut attrs = [ct, md, st];
    attrs.sort();
    let concatenated: Vec<u8> = attrs.concat();
    let for_signing = set(&concatenated);
    // The implicit [0] field form: same content, context tag instead of
    // the universal SET tag.
    let implicit = tlv(0xA0, &concatenated);
    (for_signing, implicit)
}

/// Issuer-and-serial extraction from certificate DER through the native
/// decoder: byte-exact issuer encoding and raw serial, never semantic
/// reparsing. Returns (issuer_der, serial_bytes_as_stored).
#[cfg(windows)]
pub fn extract_issuer_serial(cert_der: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    use windows_sys::Win32::Security::Cryptography::{
        CERT_INFO, CryptDecodeObject, X509_ASN_ENCODING, X509_CERT_TO_BE_SIGNED,
    };
    let mut info_ptr: *mut CERT_INFO = std::ptr::null_mut();
    let mut size = 0u32;
    let ok = unsafe {
        CryptDecodeObject(
            X509_ASN_ENCODING,
            X509_CERT_TO_BE_SIGNED,
            cert_der.as_ptr(),
            cert_der.len() as u32,
            0,
            std::ptr::null_mut(),
            &mut size,
        )
    };
    if ok == 0 || size == 0 {
        return None;
    }
    let mut buffer = vec![0u8; size as usize];
    let decoded = unsafe {
        CryptDecodeObject(
            X509_ASN_ENCODING,
            X509_CERT_TO_BE_SIGNED,
            cert_der.as_ptr(),
            cert_der.len() as u32,
            0,
            buffer.as_mut_ptr() as *mut _,
            &mut size,
        )
    };
    if decoded == 0 {
        return None;
    }
    // CERT_INFO is a flat struct at the buffer start; issuer is a
    // CERT_NAME_BLOB (cbData/pbData pair) and serial a CRYPT_INTEGER_BLOB.
    // Read the fields through the decoded struct layout.
    let info = unsafe { &*(buffer.as_ptr() as *const CERT_INFO) };
    let _ = &mut info_ptr;
    let issuer = unsafe {
        std::slice::from_raw_parts(info.Issuer.pbData, info.Issuer.cbData as usize).to_vec()
    };
    let serial = unsafe {
        std::slice::from_raw_parts(info.SerialNumber.pbData, info.SerialNumber.cbData as usize)
            .to_vec()
    };
    if issuer.is_empty() || serial.is_empty() {
        return None;
    }
    // CAPI stores serial little-endian; DER INTEGER is big-endian.
    let serial_der: Vec<u8> = serial.iter().rev().copied().collect();
    Some((issuer, serial_der))
}

/// Assemble a complete detached SignedData envelope.
pub fn assemble_signed_data(
    cert_der: &[u8],
    issuer_der: &[u8],
    serial_der: &[u8],
    implicit_attrs: &[u8],
    signature: &[u8],
) -> Vec<u8> {
    // SignerInfo
    let mut sid_body = issuer_der.to_vec();
    sid_body.extend_from_slice(&integer_zero_or_positive(serial_der));
    let sid = sequence(&sid_body);

    let mut signer_body = integer_small(1);
    signer_body.extend_from_slice(&sid);
    signer_body.extend_from_slice(&algorithm_identifier(&oid::SHA256));
    signer_body.extend_from_slice(implicit_attrs);
    signer_body.extend_from_slice(&algorithm_identifier(&oid::SHA256_WITH_RSA));
    signer_body.extend_from_slice(&tlv(0x04, signature));
    let signer_info = sequence(&signer_body);

    // encapContentInfo: detached — content type only, no content.
    let encap = sequence(&oid_tlv(&oid::DATA));

    // certificates [0] IMPLICIT — the raw cert encodings concatenate
    // directly under the context tag.
    let certs = tlv(0xA0, cert_der);

    let mut body = integer_small(1);
    body.extend_from_slice(&set(&algorithm_identifier(&oid::SHA256)));
    body.extend_from_slice(&encap);
    body.extend_from_slice(&certs);
    body.extend_from_slice(&set(&signer_info));

    // ContentInfo: oid signedData + [0] EXPLICIT SignedData
    let mut content_info_body = oid_tlv(&[
        0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02, // signedData
    ]);
    content_info_body.extend_from_slice(&tlv(0xA0, &sequence(&body)));
    sequence(&content_info_body)
}

/// The content digest for detached signing: SHA-256 over the exact
/// concatenated segments — byte-range fidelity is the caller's contract.
pub fn content_digest(contents: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in contents {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// Produce a detached CMS SignedData whose signature comes from the
/// token through the engine's discipline: SHA-256 of the signedAttrs
/// SET-encoding is the challenge digest; the engine wraps it in
/// DigestInfo exactly once; the token performs raw RSA. The assembled
/// envelope is byte-exact RFC 5652 — what any conformant verifier reads.
pub fn sign_detached_token(
    port: &mut impl crate::signer::SignerPort,
    contents: &[&[u8]],
    cert_der: &[u8],
    signing_epoch: u64,
    expected_key_id: &str,
) -> Result<Vec<u8>, CmsTokenError> {
    use crate::signer::{Mechanism, SignOutcome, sign_challenge};
    let digest = content_digest(contents);
    let (for_signing, implicit) = build_signed_attrs(&digest, signing_epoch);
    let attrs_hash: [u8; 32] = Sha256::digest(&for_signing).into();
    let outcome = sign_challenge(
        port,
        "cms-detached",
        "rsa",
        Mechanism::RsaPkcs1Sha256,
        &attrs_hash,
        expected_key_id,
    );
    let SignOutcome::Success(signature) = outcome else {
        return Err(match outcome {
            SignOutcome::KeyMismatch => CmsTokenError::KeyMismatch,
            _ => CmsTokenError::SigningFailed,
        });
    };
    let (issuer_der, serial_der) =
        extract_issuer_serial(cert_der).ok_or(CmsTokenError::CertificateUndecodable)?;
    Ok(assemble_signed_data(
        cert_der,
        &issuer_der,
        &serial_der,
        &implicit,
        &signature,
    ))
}
