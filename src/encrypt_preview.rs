//! Offline encryption preview (slice 06.02): recipient selection and
//! envelope metadata inspection without any encryption, decryption, or
//! key access. Encrypt preview reports plaintext hash/length, recipient
//! fingerprints, validity and key-usage problems, and an honest algorithm
//! proposal. Decrypt preview reports envelope structure without ever
//! producing plaintext — preview cannot decrypt because it holds no key
//! access machinery at all.

#![cfg(windows)]

use serde::Serialize;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EncryptPreviewError {
    InputUnreadable,
    CertificateMalformed,
    EnvelopeMalformed,
}

impl EncryptPreviewError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::InputUnreadable => "encrypt-input-unreadable",
            Self::CertificateMalformed => "recipient-certificate-malformed",
            Self::EnvelopeMalformed => "envelope-malformed",
        }
    }
}

/// Public facts about one recipient certificate relevant to encryption
/// selection — never trust, never revocation, never personal identifiers
/// beyond what selection requires.
#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct RecipientReport {
    pub sha256: String,
    pub not_before_epoch: i64,
    pub not_after_epoch: i64,
    /// Key-usage encryption capability as declared by the certificate:
    /// `capable` when keyEncipherment or dataEncipherment is present (or
    /// no keyUsage extension constrains usage), `incapable` when the
    /// extension exists and permits neither, `unknown` when extensions
    /// cannot be decoded.
    pub encryption_usage: &'static str,
    /// Validity state at capture time.
    pub validity_at_capture: &'static str,
    /// Problems block use: expired, incapable usage. Empty means no
    /// structural problem — never a trust claim.
    pub usage_problems: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct EncryptPreview {
    pub input_sha256: String,
    pub input_len: u64,
    pub recipients: Vec<RecipientReport>,
    /// Duplicate recipient fingerprints are a selection error — reported
    /// per acceptance, never silently deduplicated.
    pub duplicates_rejected: Vec<String>,
    /// Algorithm proposal honesty: the modern authenticated profile is
    /// preferred; CMS interoperability may force legacy unauthenticated
    /// CBC, which is disclosed as integrity=not_provided, never hidden.
    pub algorithm_proposal: &'static str,
    pub integrity_note: &'static str,
    // Preview performs nothing.
    pub preview_network_access: bool,
    pub preview_key_access: bool,
    pub preview_persistent_write: bool,
}

fn filetime_to_epoch(high: u32, low: u32) -> i64 {
    ((high as i64) << 32 | low as i64) / 10_000_000 - 11_644_473_600
}

/// Key usage bits from the certificate through the platform decoder.
/// Returns None when the extension is absent (unconstrained) vs Some
/// bitmask when present.
fn certificate_key_usage(
    context: *const windows_sys::Win32::Security::Cryptography::CERT_CONTEXT,
) -> Option<Option<u32>> {
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_BIT_BLOB, CertGetEnhancedKeyUsage, CryptDecodeObject, X509_ASN_ENCODING,
        X509_KEY_USAGE,
    };
    // First try the key usage extension directly.
    let info = unsafe { &*(*context).pCertInfo };
    // CertFindExtension takes the extension OID STRING ("2.5.29.15" =
    // szOID_KEY_USAGE) — NOT the X509_KEY_USAGE decode-type constant,
    // which is the small integer 14 cast to a pointer. Passing the
    // decode constant dereferences address 14: an access violation
    // found by staged instrumentation.
    let extension = unsafe {
        windows_sys::Win32::Security::Cryptography::CertFindExtension(
            windows_sys::Win32::Security::Cryptography::szOID_KEY_USAGE,
            info.cExtension,
            info.rgExtension,
        )
    };
    if extension.is_null() {
        return Some(None); // absent = unconstrained
    }
    let ext = unsafe { &*extension };
    // Two-phase decode: CryptDecodeObject variable-length output
    // requires sizing first — the bit-string bytes live inside the
    // allocated decode buffer, so a fixed struct-sized buffer is
    // memory-unsafe (caught as an access violation in testing).
    let mut needed = 0u32;
    let sized = unsafe {
        CryptDecodeObject(
            X509_ASN_ENCODING,
            X509_KEY_USAGE,
            ext.Value.pbData,
            ext.Value.cbData,
            0,
            std::ptr::null_mut(),
            &mut needed,
        )
    };
    if sized == 0 || needed == 0 || needed > 4096 {
        return None;
    }
    let mut buffer = vec![0u8; needed as usize];
    let decoded = unsafe {
        CryptDecodeObject(
            X509_ASN_ENCODING,
            X509_KEY_USAGE,
            ext.Value.pbData,
            ext.Value.cbData,
            0,
            buffer.as_mut_ptr() as *mut _,
            &mut needed,
        )
    };
    if decoded == 0 {
        return None; // undecodable = unknown
    }
    let usage = unsafe { &*(buffer.as_ptr() as *const CRYPT_BIT_BLOB) };
    // Convert the bitstring bytes to u32 flags.
    let bytes = unsafe { std::slice::from_raw_parts(usage.pbData, usage.cbData as usize) };
    let mut flags = 0u32;
    for (index, byte) in bytes.iter().enumerate() {
        flags |= (*byte as u32) << (index * 8);
    }
    let _ = CertGetEnhancedKeyUsage as *const () as usize; // silence unused import path
    Some(Some(flags))
}

const KEY_ENCIPHERMENT: u32 = 0x20;
const DATA_ENCIPHERMENT: u32 = 0x10;

/// Analyze one recipient certificate for encryption selection.
pub fn analyze_recipient(
    der: &[u8],
    captured_at_epoch: i64,
) -> Result<RecipientReport, EncryptPreviewError> {
    use sha2::Digest as _;
    use windows_sys::Win32::Security::Cryptography::{
        CertCreateCertificateContext, CertFreeCertificateContext, PKCS_7_ASN_ENCODING,
        X509_ASN_ENCODING,
    };
    if der.is_empty() || der.len() > 16 * 1024 {
        return Err(EncryptPreviewError::CertificateMalformed);
    }
    let context = unsafe {
        CertCreateCertificateContext(
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            der.as_ptr(),
            der.len() as u32,
        )
    };
    if context.is_null() {
        return Err(EncryptPreviewError::CertificateMalformed);
    }
    let report = {
        let info = unsafe { &*(*context).pCertInfo };
        let not_before =
            filetime_to_epoch(info.NotBefore.dwHighDateTime, info.NotBefore.dwLowDateTime);
        let not_after =
            filetime_to_epoch(info.NotAfter.dwHighDateTime, info.NotAfter.dwLowDateTime);
        let usage_bits = certificate_key_usage(context);
        let (encryption_usage, mut problems): (std::string::String, Vec<std::string::String>) =
            match usage_bits {
                None => ("unknown".into(), vec!["key-usage-undecodable".to_string()]),
                Some(None) => ("capable".into(), Vec::new()), // unconstrained
                Some(Some(bits)) => {
                    if bits & (KEY_ENCIPHERMENT | DATA_ENCIPHERMENT) != 0 {
                        ("capable".into(), Vec::new())
                    } else {
                        (
                            "incapable".into(),
                            vec!["key-usage-excludes-encryption".to_string()],
                        )
                    }
                }
            };
        let validity = if captured_at_epoch < not_before {
            problems.push("certificate-not-yet-valid".into());
            "not-yet-valid"
        } else if captured_at_epoch > not_after {
            problems.push("certificate-expired".into());
            "expired"
        } else {
            "valid"
        };
        RecipientReport {
            sha256: format!("{:x}", sha2::Sha256::digest(der)),
            not_before_epoch: not_before,
            not_after_epoch: not_after,
            encryption_usage: match encryption_usage.as_str() {
                "capable" => "capable",
                "incapable" => "incapable",
                _ => "unknown",
            },
            validity_at_capture: validity,
            usage_problems: problems,
        }
    };
    unsafe {
        CertFreeCertificateContext(context);
    }
    Ok(report)
}

/// Build the offline encrypt preview from input bytes and recipient
/// certificate DERs.
pub fn preview_encrypt(
    input: &[u8],
    recipient_ders: &[Vec<u8>],
    captured_at_epoch: i64,
) -> Result<EncryptPreview, EncryptPreviewError> {
    use sha2::Digest as _;
    if input.len() > 64 * 1024 * 1024 {
        return Err(EncryptPreviewError::InputUnreadable);
    }
    let mut recipients = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut duplicates = Vec::new();
    for der in recipient_ders {
        let report = analyze_recipient(der, captured_at_epoch)?;
        if !seen.insert(report.sha256.clone()) {
            duplicates.push(report.sha256.clone());
        }
        recipients.push(report);
    }
    Ok(EncryptPreview {
        input_sha256: format!("{:x}", sha2::Sha256::digest(input)),
        input_len: input.len() as u64,
        recipients,
        duplicates_rejected: duplicates,
        algorithm_proposal: "aes-256-gcm-preferred-cbc-legacy-disclosed",
        integrity_note: "authenticated-encryption-preferred; legacy-cbc-reports-integrity-not-provided-never-tamper-detection",
        preview_network_access: false,
        preview_key_access: false,
        preview_persistent_write: false,
    })
}

/// Envelope metadata visible without decryption: recipient count and
/// whether the structure parses as enveloped data at all. No plaintext,
/// no key access — the decode reads structure only.
#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct EnvelopePreview {
    pub parses_as_enveloped: bool,
    pub recipient_count: u32,
    /// Key availability is never probed in preview: token access would
    /// be a session. Reported as unknown always.
    pub key_availability: &'static str,
    pub plaintext_obtained: bool,
    pub preview_network_access: bool,
}

pub fn preview_envelope(cms: &[u8]) -> Result<EnvelopePreview, EncryptPreviewError> {
    use windows_sys::Win32::Security::Cryptography::{
        CMSG_ENVELOPED, CMSG_TYPE_PARAM, CryptMsgClose, CryptMsgGetParam, CryptMsgOpenToDecode,
        CryptMsgUpdate, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
    };
    if cms.is_empty() || cms.len() > 16 * 1024 * 1024 {
        return Err(EncryptPreviewError::EnvelopeMalformed);
    }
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
        return Err(EncryptPreviewError::EnvelopeMalformed);
    }
    let result = (|| {
        if unsafe { CryptMsgUpdate(message, cms.as_ptr(), cms.len() as u32, 1) } == 0 {
            return None;
        }
        let mut msg_type = 0u32;
        let mut size = size_of::<u32>() as u32;
        if unsafe {
            CryptMsgGetParam(
                message,
                CMSG_TYPE_PARAM,
                0,
                &mut msg_type as *mut _ as *mut _,
                &mut size,
            )
        } == 0
        {
            return None;
        }
        let recipient_count = if msg_type == CMSG_ENVELOPED {
            use windows_sys::Win32::Security::Cryptography::CMSG_RECIPIENT_COUNT_PARAM;
            let mut count = 0u32;
            let mut size = size_of::<u32>() as u32;
            if unsafe {
                CryptMsgGetParam(
                    message,
                    CMSG_RECIPIENT_COUNT_PARAM,
                    0,
                    &mut count as *mut _ as *mut _,
                    &mut size,
                )
            } != 0
            {
                count
            } else {
                0
            }
        } else {
            0
        };
        Some((msg_type == CMSG_ENVELOPED, recipient_count))
    })();
    unsafe {
        CryptMsgClose(message);
    }
    let (parses, recipient_count) = result.ok_or(EncryptPreviewError::EnvelopeMalformed)?;
    Ok(EnvelopePreview {
        parses_as_enveloped: parses,
        recipient_count,
        key_availability: "unknown-not-probed-in-preview",
        plaintext_obtained: false,
        preview_network_access: false,
    })
}
