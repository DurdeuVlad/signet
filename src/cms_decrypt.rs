//! CMS envelope decryption (slice 06.04): decrypts envelopes using
//! private keys accessed through explicit platform stores — never
//! exported, never visible to callers. Keys are used in-place by the
//! platform; this module handles ciphertext in and plaintext out only.
//! Plaintext returns to the document owner and nowhere else.

#![cfg(windows)]

use windows_sys::Win32::Security::Cryptography::HCERTSTORE;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecryptError {
    EnvelopeMalformed,
    /// No certificate+key in the searched stores matches any recipient
    /// — the exact honest state, never a partial-match guess.
    NoMatchingKey,
    PlatformFailure(u32),
}

impl DecryptError {
    pub fn reason(&self) -> &'static str {
        match self {
            Self::EnvelopeMalformed => "decrypt-envelope-malformed",
            Self::NoMatchingKey => "decrypt-no-matching-key",
            Self::PlatformFailure(_) => "decrypt-platform-failure",
        }
    }
}

/// Decrypt an envelope against keys in the explicitly supplied stores.
/// Store handles are borrowed; keys never leave them. Supplying the
/// stores explicitly — rather than implicitly searching user stores —
// is the honest isolation boundary: tests use memory stores with
// synthetic keys, production lanes will use token-backed stores.
pub fn decrypt_envelope(
    envelope: &[u8],
    stores: &mut [HCERTSTORE],
) -> Result<Vec<u8>, DecryptError> {
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_DECRYPT_MESSAGE_PARA, CryptDecryptMessage, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
    };
    if envelope.is_empty() || envelope.len() > 64 * 1024 * 1024 {
        return Err(DecryptError::EnvelopeMalformed);
    }
    if stores.is_empty() {
        return Err(DecryptError::NoMatchingKey);
    }
    let mut para = CRYPT_DECRYPT_MESSAGE_PARA {
        cbSize: size_of::<CRYPT_DECRYPT_MESSAGE_PARA>() as u32,
        dwMsgAndCertEncodingType: X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
        cCertStore: stores.len() as u32,
        rghCertStore: stores.as_mut_ptr(),
    };
    // Two-phase sizing.
    let mut needed = 0u32;
    let sized = unsafe {
        CryptDecryptMessage(
            &para,
            envelope.as_ptr(),
            envelope.len() as u32,
            std::ptr::null_mut(),
            &mut needed,
            std::ptr::null_mut(),
        )
    };
    if sized == 0 {
        let error = unsafe { windows_sys::Win32::Foundation::GetLastError() };
        return Err(if error != 0 {
            DecryptError::PlatformFailure(error)
        } else {
            DecryptError::NoMatchingKey
        });
    }
    let mut buffer = vec![0u8; needed as usize];
    let decrypted = unsafe {
        CryptDecryptMessage(
            &mut para,
            envelope.as_ptr(),
            envelope.len() as u32,
            buffer.as_mut_ptr(),
            &mut needed,
            std::ptr::null_mut(),
        )
    };
    if decrypted == 0 {
        return Err(DecryptError::PlatformFailure(unsafe {
            windows_sys::Win32::Foundation::GetLastError()
        }));
    }
    buffer.truncate(needed as usize);
    Ok(buffer)
}
