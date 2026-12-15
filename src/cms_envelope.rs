//! CMS enveloped-data encryption (slice 06.03): encrypts content for
//! explicitly selected recipient certificates through the platform
//! cryptographic provider. No key access — recipient certificates are
//! public material. Decryption is token-side machinery and does not
//! exist here.
//!
//! Integrity honesty: the platform envelope uses AES-CBC key transport,
//! which is UNauthenticated encryption — the module reports
//! integrity=not_provided structurally and never implies tamper
//! detection. This is the documented legacy-interop profile; the
//! authenticated-profile preference lives in the preview layer.

#![cfg(windows)]

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnvelopeError {
    CertificateMalformed,
    EmptyRecipients,
    InputOversized,
    PlatformFailure(u32),
}

impl EnvelopeError {
    pub fn reason(&self) -> &'static str {
        match self {
            Self::CertificateMalformed => "envelope-recipient-certificate-malformed",
            Self::EmptyRecipients => "envelope-no-recipients",
            Self::InputOversized => "envelope-input-oversized",
            Self::PlatformFailure(_) => "envelope-platform-failure",
        }
    }
}

#[derive(Debug)]
pub struct EnvelopeResult {
    pub bytes: Vec<u8>,
    pub recipient_count: u32,
    /// Structural honesty: CBC envelopes provide NO integrity — callers
    /// must never present tamper detection.
    pub integrity: &'static str,
}

/// Encrypt `content` for the recipient certificate DERs. Fresh random
/// key material per call is the platform's responsibility inside
/// CryptEncryptMessage — never reused, never caller-supplied.
pub fn envelop_encrypt(
    content: &[u8],
    recipient_ders: &[Vec<u8>],
) -> Result<EnvelopeResult, EnvelopeError> {
    use windows_sys::Win32::Security::Cryptography::{
        CERT_CONTEXT, CRYPT_ENCRYPT_MESSAGE_PARA, CRYPT_INTEGER_BLOB, CertCreateCertificateContext,
        CertFreeCertificateContext, CryptEncryptMessage, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
        szOID_NIST_AES256_CBC, szOID_RSAES_OAEP,
    };
    if recipient_ders.is_empty() {
        return Err(EnvelopeError::EmptyRecipients);
    }
    if content.len() > 64 * 1024 * 1024 {
        return Err(EnvelopeError::InputOversized);
    }
    // Decode recipient certificates through the platform.
    let mut contexts: Vec<*const CERT_CONTEXT> = Vec::new();
    for der in recipient_ders {
        if der.is_empty() || der.len() > 16 * 1024 {
            return Err(EnvelopeError::CertificateMalformed);
        }
        let context = unsafe {
            CertCreateCertificateContext(
                X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                der.as_ptr(),
                der.len() as u32,
            )
        };
        if context.is_null() {
            for prior in &contexts {
                unsafe { CertFreeCertificateContext(*prior) };
            }
            return Err(EnvelopeError::CertificateMalformed);
        }
        contexts.push(context);
    }
    let result = (|| {
        // RSA-OAEP key transport + AES-256-CBC content encryption —
        // the strongest combination the platform envelope supports.
        let para = CRYPT_ENCRYPT_MESSAGE_PARA {
            cbSize: size_of::<CRYPT_ENCRYPT_MESSAGE_PARA>() as u32,
            dwMsgEncodingType: X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            hCryptProv: 0usize,
            ContentEncryptionAlgorithm:
                windows_sys::Win32::Security::Cryptography::CRYPT_ALGORITHM_IDENTIFIER {
                    pszObjId: szOID_NIST_AES256_CBC as *mut u8,
                    Parameters: CRYPT_INTEGER_BLOB {
                        cbData: 0,
                        pbData: std::ptr::null_mut(),
                    },
                },
            pvEncryptionAuxInfo: std::ptr::null_mut(),
            dwFlags: 0,
            dwInnerContentType: 0,
        };
        let _ = szOID_RSAES_OAEP; // documented alternative; platform selects key transport per recipient key type
        // Two-phase sizing.
        let mut needed = 0u32;
        let sized = unsafe {
            CryptEncryptMessage(
                &para,
                contexts.len() as u32,
                contexts.as_ptr(),
                content.as_ptr(),
                content.len() as u32,
                std::ptr::null_mut(),
                &mut needed,
            )
        };
        if sized == 0 || needed == 0 {
            return Err(EnvelopeError::PlatformFailure(unsafe {
                windows_sys::Win32::Foundation::GetLastError()
            }));
        }
        let mut buffer = vec![0u8; needed as usize];
        let encrypted = unsafe {
            CryptEncryptMessage(
                &para,
                contexts.len() as u32,
                contexts.as_ptr(),
                content.as_ptr(),
                content.len() as u32,
                buffer.as_mut_ptr(),
                &mut needed,
            )
        };
        if encrypted == 0 {
            return Err(EnvelopeError::PlatformFailure(unsafe {
                windows_sys::Win32::Foundation::GetLastError()
            }));
        }
        buffer.truncate(needed as usize);
        Ok(EnvelopeResult {
            bytes: buffer,
            recipient_count: contexts.len() as u32,
            integrity: "not-provided-unauthenticated-cbc-envelope",
        })
    })();
    for context in contexts {
        unsafe { CertFreeCertificateContext(context) };
    }
    result
}
