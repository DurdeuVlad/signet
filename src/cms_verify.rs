//! CMS/PKCS#7 detached-content verification (slice 04.02).
//!
//! Verifies every signer independently: signature math and content
//! digest per signer through the platform verifier, chain trust per
//! signer through the shared path evaluator. Integrity and trust are
//! never collapsed — a cryptographically valid signature on an
//! untrusted certificate stays exactly that. Modified content fails the
//! digest comparison inside the platform verifier; missing content is
//! a caller error, never an empty-input verification attempt.

use serde::Serialize;
use std::ptr;
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_VERIFY_MESSAGE_PARA, CryptVerifyDetachedMessageSignature, PKCS_7_ASN_ENCODING,
    X509_ASN_ENCODING,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CmsVerifyError {
    /// Input empty, oversized or undecodable — no verification attempted.
    Malformed,
    /// Content bytes absent — verification requires exact content.
    MissingContent,
}

impl CmsVerifyError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::Malformed => "cms-malformed",
            Self::MissingContent => "cms-content-missing",
        }
    }
}

#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct SignerVerification {
    pub signer_index: u32,
    /// Cryptographic verdict only — digest + signature math.
    pub integrity: &'static str,
    /// Chain verdict against the caller's explicit anchors — `unknown`
    /// without anchors, never implied trust.
    pub certificate_path: &'static str,
    pub certificate_path_reasons: Vec<String>,
    /// SHA-256 fingerprint of the signer certificate when extractable.
    pub certificate_sha256: Option<String>,
    /// Crypto failure detail for diagnostics — platform error code.
    pub crypto_error: Option<u32>,
}

#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct CmsVerification {
    pub input_sha256: String,
    pub content_sha256: String,
    pub signer_count: u32,
    pub signers: Vec<SignerVerification>,
    /// Aggregate is conservative: valid only when every signer verifies.
    pub document_integrity: &'static str,
    /// Trust is reported per signer, never aggregated into integrity.
    pub trust_note: &'static str,
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest as _;
    format!("{:x}", sha2::Sha256::digest(data))
}

/// Verify one signer index cryptographically over exact content bytes.
fn verify_signer_crypto(cms: &[u8], content: &[u8], signer_index: u32) -> Result<(), u32> {
    let Ok(cms_len) = u32::try_from(cms.len()) else {
        return Err(0);
    };
    let parameters = CRYPT_VERIFY_MESSAGE_PARA {
        cbSize: std::mem::size_of::<CRYPT_VERIFY_MESSAGE_PARA>() as u32,
        dwMsgAndCertEncodingType: X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
        ..Default::default()
    };
    let buffers = [content.as_ptr()];
    let lengths = [content.len() as u32];
    let verified = unsafe {
        CryptVerifyDetachedMessageSignature(
            &raw const parameters,
            signer_index,
            cms.as_ptr(),
            cms_len,
            1,
            buffers.as_ptr(),
            lengths.as_ptr(),
            ptr::null_mut(),
        )
    };
    if verified == 0 {
        Err(unsafe { GetLastError() })
    } else {
        Ok(())
    }
}

/// Verify a detached CMS against exact content bytes. Every signer is
/// evaluated independently; per-signer integrity and trust stay separate.
pub fn verify_detached(
    cms: &[u8],
    content: Option<&[u8]>,
    anchors: &[Vec<u8>],
) -> Result<CmsVerification, CmsVerifyError> {
    let inspection = crate::cms_inspect::inspect(cms).map_err(|_| CmsVerifyError::Malformed)?;
    if inspection.encapsulated {
        // Encapsulated content is a different contract; this entry point
        // is exactly detached verification.
        return Err(CmsVerifyError::MissingContent);
    }
    let content = match content {
        Some(bytes) if !bytes.is_empty() => bytes,
        _ => return Err(CmsVerifyError::MissingContent),
    };
    let mut signers = Vec::new();
    let mut all_valid = inspection.signer_count > 0;
    for index in 0..inspection.signer_count {
        let crypto = verify_signer_crypto(cms, content, index);
        let integrity = if crypto.is_ok() { "valid" } else { "invalid" };
        if crypto.is_err() {
            all_valid = false;
        }
        // Chain trust for THIS signer — never the first signer by accident.
        let verdict = crate::certchain::evaluate_path_for_signer(cms, anchors, index);
        let certificate_sha256 = crate::certchain::signer_and_certificates_for(cms, index)
            .map(|(signer, _)| sha256_hex(&signer));
        signers.push(SignerVerification {
            signer_index: index,
            integrity,
            certificate_path: verdict.path,
            certificate_path_reasons: verdict
                .reasons
                .iter()
                .map(|reason| reason.to_string())
                .collect(),
            certificate_sha256,
            crypto_error: crypto.err(),
        });
    }
    Ok(CmsVerification {
        input_sha256: sha256_hex(cms),
        content_sha256: sha256_hex(content),
        signer_count: inspection.signer_count,
        signers,
        document_integrity: if all_valid { "valid" } else { "invalid" },
        trust_note: "integrity-is-not-trust-per-signer-verdicts-apply",
    })
}
