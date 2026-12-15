//! CMS/PKCS#7 content inspection (slice 04.01).
//!
//! Inspection reports what the bytes actually are: the parsed content
//! type, whether content is encapsulated or detached, content hash and
//! signer identifiers. A file extension never determines type — this
//! module never sees filenames, only bytes, so extension-driven parsing
//! is impossible by construction. Malformed input fails closed through
//! the platform decoder; unsupported shapes report honestly rather than
//! guessing a parsing mode.

use std::ptr;
use windows_sys::Win32::Security::Cryptography::{
    CMSG_CERT_COUNT_PARAM, CMSG_CONTENT_PARAM, CMSG_SIGNER_COUNT_PARAM, CMSG_TYPE_PARAM,
    CryptMsgClose, CryptMsgGetParam, CryptMsgOpenToDecode, CryptMsgUpdate, PKCS_7_ASN_ENCODING,
    X509_ASN_ENCODING,
};

const ENCODING: u32 = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
/// Inspection input cap — CMS blobs are small envelopes, not media.
const MAX_CMS_BYTES: usize = 32 << 20;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InspectError {
    /// Input empty, oversized or undecodable as CMS.
    Malformed,
    /// Decodes as CMS but not a SignedData structure — inspection is
    /// honest about what it does not support.
    UnsupportedType,
}

impl InspectError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::Malformed => "cms-malformed",
            Self::UnsupportedType => "cms-unsupported-type",
        }
    }
}

/// What inspection established about one CMS blob.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CmsInspection {
    /// Parsed content type label — signedData is the only supported type.
    pub content_type: String,
    /// Whether the content bytes ride inside the message (encapsulated)
    /// or travel separately (detached).
    pub encapsulated: bool,
    /// SHA-256 of the exact input bytes inspected.
    pub input_sha256: String,
    /// SHA-256 of the encapsulated content, when present.
    pub content_sha256: Option<String>,
    /// Number of signer infos the message carries — every signer is
    /// counted, none dropped.
    pub signer_count: u32,
    /// DER certificates embedded in the message — public material only.
    pub certificate_count: u32,
}

fn msg_param(message: *mut core::ffi::c_void, param: u32, index: u32) -> Option<Vec<u8>> {
    let mut size = 0u32;
    if unsafe { CryptMsgGetParam(message, param, index, ptr::null_mut(), &mut size) } == 0 {
        return None;
    }
    let mut buffer = vec![0u8; size as usize];
    if unsafe { CryptMsgGetParam(message, param, index, buffer.as_mut_ptr().cast(), &mut size) }
        == 0
    {
        return None;
    }
    buffer.truncate(size as usize);
    Some(buffer)
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest as _;
    format!("{:x}", sha2::Sha256::digest(data))
}

/// Inspect one CMS blob. Extension-independent by construction: the type
/// verdict comes from the parsed ContentInfo alone.
pub fn inspect(cms: &[u8]) -> Result<CmsInspection, InspectError> {
    if cms.is_empty() || cms.len() > MAX_CMS_BYTES {
        return Err(InspectError::Malformed);
    }
    let input_sha256 = sha256_hex(cms);
    let message = unsafe { CryptMsgOpenToDecode(ENCODING, 0, 0, 0, ptr::null(), ptr::null()) };
    if message.is_null() {
        return Err(InspectError::Malformed);
    }
    let result = (|| {
        if unsafe { CryptMsgUpdate(message, cms.as_ptr(), cms.len() as u32, 1) } == 0 {
            return Err(InspectError::Malformed);
        }
        // Message type: CMSG_TYPE_PARAM is the numeric CMS type — 2 is
        // signedData per the platform headers.
        let type_bytes = msg_param(message, CMSG_TYPE_PARAM, 0).ok_or(InspectError::Malformed)?;
        if type_bytes.len() < 4 {
            return Err(InspectError::Malformed);
        }
        let message_type = u32::from_le_bytes(
            type_bytes[..4]
                .try_into()
                .map_err(|_| InspectError::Malformed)?,
        );
        const CMSG_SIGNED: u32 = 2;
        if message_type != CMSG_SIGNED {
            return Err(InspectError::UnsupportedType);
        }
        let signer_count = msg_param(message, CMSG_SIGNER_COUNT_PARAM, 0)
            .and_then(|bytes| {
                bytes
                    .get(..4)
                    .and_then(|head| u32::from_le_bytes(head.try_into().ok()?).into())
            })
            .unwrap_or(0);
        let certificate_count = msg_param(message, CMSG_CERT_COUNT_PARAM, 0)
            .and_then(|bytes| {
                bytes
                    .get(..4)
                    .and_then(|head| u32::from_le_bytes(head.try_into().ok()?).into())
            })
            .unwrap_or(0);
        // Encapsulated content: CMSG_CONTENT_PARAM yields the inner
        // content when present. Detached messages carry none.
        let content = msg_param(message, CMSG_CONTENT_PARAM, 0).unwrap_or_default();
        let encapsulated = !content.is_empty();
        Ok(CmsInspection {
            content_type: "signedData".into(),
            encapsulated,
            input_sha256,
            content_sha256: if encapsulated {
                Some(sha256_hex(&content))
            } else {
                None
            },
            signer_count,
            certificate_count,
        })
    })();
    unsafe {
        CryptMsgClose(message);
    }
    result
}
