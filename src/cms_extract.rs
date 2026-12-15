//! Encapsulated CMS content extraction (slice 04.03).
//!
//! Pure in-memory extraction only: the module never touches the
//! filesystem. Publishing extracted bytes to a destination is composed
//! by callers through the shared publish machinery, which owns the
//! no-overwrite, no-traversal and durability contract — extraction
//! itself cannot escape or overwrite anything because it holds no path.

use std::ptr;
use windows_sys::Win32::Security::Cryptography::{
    CMSG_CONTENT_PARAM, CryptMsgClose, CryptMsgGetParam, CryptMsgOpenToDecode, CryptMsgUpdate,
    PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExtractError {
    /// Input empty, oversized or undecodable as CMS.
    Malformed,
    /// Valid CMS but carries no embedded content — detached signatures
    /// have nothing to extract; extraction is never a guess.
    NotEncapsulated,
    /// Decodable CMS but not a SignedData structure.
    UnsupportedType,
}

impl ExtractError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::Malformed => "cms-malformed",
            Self::NotEncapsulated => "cms-not-encapsulated",
            Self::UnsupportedType => "cms-not-signed-data",
        }
    }
}

/// Extract the exact embedded content bytes of an encapsulated CMS
/// SignedData. Byte-for-byte fidelity is the entire contract: binary
/// content is never normalized, transcoded or interpreted.
pub fn extract_encapsulated(cms: &[u8]) -> Result<Vec<u8>, ExtractError> {
    let inspection = crate::cms_inspect::inspect(cms).map_err(|error| match error {
        crate::cms_inspect::InspectError::Malformed => ExtractError::Malformed,
        crate::cms_inspect::InspectError::UnsupportedType => ExtractError::UnsupportedType,
    })?;
    if !inspection.encapsulated {
        return Err(ExtractError::NotEncapsulated);
    }
    // Inspection already proved the structure decodes; re-open for the
    // content parameter because inspection deliberately drops it.
    let message = unsafe {
        CryptMsgOpenToDecode(
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            0,
            0,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    if message.is_null() {
        return Err(ExtractError::Malformed);
    }
    let result = (|| {
        let updated = unsafe { CryptMsgUpdate(message, cms.as_ptr(), cms.len() as u32, 1) };
        if updated == 0 {
            return Err(ExtractError::Malformed);
        }
        let mut size = 0u32;
        let sized =
            unsafe { CryptMsgGetParam(message, CMSG_CONTENT_PARAM, 0, ptr::null_mut(), &mut size) };
        if sized == 0 {
            return Err(ExtractError::Malformed);
        }
        if size == 0 {
            // Decodes cleanly yet carries no content — detached after all
            // or an empty encapsulated payload. Empty content is not a
            // meaningful extraction outcome; refuse to invent one.
            return Err(ExtractError::NotEncapsulated);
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
        if read == 0 {
            return Err(ExtractError::Malformed);
        }
        content.truncate(size as usize);
        Ok(content)
    })();
    unsafe {
        CryptMsgClose(message);
    }
    result
}
