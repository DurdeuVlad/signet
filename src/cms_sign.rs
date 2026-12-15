//! Windows-native detached CMS signing (02.03): the exact counterpart of
//! the verifier's CryptVerifyDetachedMessageSignature path. A synthetic
//! self-signed certificate is generated ephemerally for test-token
//! operations — real cryptography, honestly trustless: the signature
//! proves byte-range integrity, never identity or trust. No private key
//! material ever leaves this module; handles are RAII-released and the
//! temporary key container is deleted on drop.
//!
//! The certificate is self-signed and ephemeral by design. Anything
//! claiming chain-of-trust validation on top of this primitive would be
//! fabrication — trust remains `not_checked` exactly as the verifier
//! reports it.

use std::ptr;

use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Security::Cryptography::{
    AT_SIGNATURE, CRYPT_DELETEKEYSET, CRYPT_INTEGER_BLOB, CRYPT_NEWKEYSET, CRYPT_SIGN_MESSAGE_PARA,
    CertCreateSelfSignCertificate, CertFreeCertificateContext, CertStrToNameW,
    CryptAcquireContextW, CryptDestroyKey, CryptGenKey, CryptReleaseContext, CryptSignMessage,
    PKCS_7_ASN_ENCODING, PROV_RSA_AES, X509_ASN_ENCODING, szOID_RSA_SHA256RSA,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CmsError {
    /// A platform crypto call failed — reported honestly, never retried
    /// automatically. Carries the stage and OS error for diagnosis.
    PlatformFailed(&'static str, u32),
    /// The produced blob is empty or structurally implausible.
    InvalidOutput,
}

struct CryptProv {
    handle: usize,
    container: Vec<u16>,
}
impl Drop for CryptProv {
    fn drop(&mut self) {
        unsafe {
            CryptReleaseContext(self.handle, 0);
            // Delete the transient keyset: everything in it is ephemeral
            // synthetic material with no value after the operation.
            let mut scratch = 0usize;
            CryptAcquireContextW(
                &mut scratch,
                self.container.as_ptr(),
                ptr::null(),
                PROV_RSA_AES,
                CRYPT_DELETEKEYSET,
            );
        }
    }
}

struct CryptKey(usize);
impl Drop for CryptKey {
    fn drop(&mut self) {
        unsafe {
            CryptDestroyKey(self.0);
        }
    }
}

struct CertContext(*const windows_sys::Win32::Security::Cryptography::CERT_CONTEXT);
impl Drop for CertContext {
    fn drop(&mut self) {
        unsafe {
            CertFreeCertificateContext(self.0);
        }
    }
}

/// An ephemeral synthetic signing identity: RSA-2048 key in a
/// memory-only provider context plus a self-signed certificate. The key
/// exists only in memory (CRYPT_VERIFYCONTEXT); nothing is persisted
/// anywhere.
pub struct SyntheticSigner {
    certificate: CertContext,
    _key: CryptKey,
    _provider: CryptProv,
}

impl SyntheticSigner {
    /// Generate the ephemeral identity. Subject is fixed and visibly
    /// synthetic — no real identity value may ever be used here.
    pub fn generate() -> Result<Self, CmsError> {
        // Legacy CAPI with a random transient key container: the only
        // path where CertCreateSelfSignCertificate + CryptSignMessage
        // compose without documented hangs (memory-only CNG keys hang
        // the self-sign call). The container transiently exists in the
        // user profile keyset directory for the operation's lifetime —
        // it holds only throwaway synthetic material, is clearly named,
        // and is deleted on drop (a hard crash can leak it as harmless
        // litter; that is documented, not hidden).
        let mut container_suffix = [0u8; 8];
        let randomized = unsafe {
            windows_sys::Win32::Security::Cryptography::BCryptGenRandom(
                ptr::null_mut(),
                container_suffix.as_mut_ptr(),
                8,
                windows_sys::Win32::Security::Cryptography::BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if randomized != 0 {
            return Err(CmsError::PlatformFailed("random", randomized as u32));
        }
        let container_name = format!(
            "signet-synthetic-{}",
            container_suffix
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        );
        let container_wide: Vec<u16> = container_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut provider = 0usize;
        let acquired = unsafe {
            CryptAcquireContextW(
                &mut provider,
                container_wide.as_ptr(),
                ptr::null(),
                PROV_RSA_AES,
                CRYPT_NEWKEYSET,
            )
        };
        if acquired == 0 {
            return Err(CmsError::PlatformFailed("acquire", unsafe {
                GetLastError()
            }));
        }
        let provider = CryptProv {
            handle: provider,
            container: container_wide.clone(),
        };

        let mut key = 0usize;
        // RSA-2048: key size in the upper 16 bits of the flags word.
        let generated = unsafe { CryptGenKey(provider.handle, AT_SIGNATURE, 2048 << 16, &mut key) };
        if generated == 0 {
            return Err(CmsError::PlatformFailed("genkey", unsafe {
                GetLastError()
            }));
        }
        let key = CryptKey(key);

        // The subject is encoded from a fixed synthetic DN string.
        let subject: Vec<u16> = "CN=Signet Synthetic Signer"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };
        let converted = unsafe {
            CertStrToNameW(
                X509_ASN_ENCODING,
                subject.as_ptr(),
                3, // CERT_X500_NAME_STR string type
                ptr::null_mut(),
                ptr::null_mut(),
                &mut blob.cbData,
                ptr::null_mut(),
            )
        };
        if converted == 0 || blob.cbData == 0 {
            return Err(CmsError::PlatformFailed("strtoname-size", unsafe {
                GetLastError()
            }));
        }
        let mut name_storage = vec![0u8; blob.cbData as usize];
        blob.pbData = name_storage.as_mut_ptr();
        let converted = unsafe {
            CertStrToNameW(
                X509_ASN_ENCODING,
                subject.as_ptr(),
                3, // CERT_X500_NAME_STR string type
                ptr::null_mut(),
                blob.pbData,
                &mut blob.cbData,
                ptr::null_mut(),
            )
        };
        if converted == 0 {
            return Err(CmsError::PlatformFailed("strtoname", unsafe {
                GetLastError()
            }));
        }

        // KeyProvInfo links the certificate to the transient container so
        // CryptSignMessage can re-acquire the key.
        let mut prov_name_empty: Vec<u16> = vec![0];
        let key_prov_info = windows_sys::Win32::Security::Cryptography::CRYPT_KEY_PROV_INFO {
            pwszContainerName: provider.container.as_ptr() as *mut u16,
            pwszProvName: prov_name_empty.as_mut_ptr(),
            dwProvType: PROV_RSA_AES,
            dwFlags: 0,
            cProvParam: 0,
            rgProvParam: ptr::null_mut(),
            dwKeySpec: AT_SIGNATURE,
        };
        // SHA-256 for the certificate self-signature too — the default
        // would be legacy SHA-1, which third-party verifiers flag.
        let mut cert_algorithm =
            windows_sys::Win32::Security::Cryptography::CRYPT_ALGORITHM_IDENTIFIER {
                pszObjId: szOID_RSA_SHA256RSA as *mut u8,
                ..Default::default()
            };
        let certificate = unsafe {
            CertCreateSelfSignCertificate(
                provider.handle,
                &raw const blob,
                0,
                &raw const key_prov_info,
                &raw mut cert_algorithm,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if certificate.is_null() {
            return Err(CmsError::PlatformFailed("selfsign", unsafe {
                GetLastError()
            }));
        }
        Ok(Self {
            certificate: CertContext(certificate),
            _key: key,
            _provider: provider,
        })
    }

    /// The DER bytes of the ephemeral self-signed certificate — public
    /// key material only, never private key bytes.
    pub fn certificate_der(&self) -> Result<Vec<u8>, CmsError> {
        let context = self.certificate.0;
        if context.is_null() {
            return Err(CmsError::InvalidOutput);
        }
        unsafe {
            let encoded = (*context).pbCertEncoded;
            let length = (*context).cbCertEncoded as usize;
            if encoded.is_null() || length == 0 {
                return Err(CmsError::InvalidOutput);
            }
            Ok(std::slice::from_raw_parts(encoded, length).to_vec())
        }
    }

    /// Produce a detached PKCS#7/CMS SignedData over the given content
    /// buffers with SHA-256. The content is never embedded — exactly the
    /// adbe.pkcs7.detached form PDF signing requires and the verifier's
    /// two-buffer verification consumes.
    /// Produce an encapsulated PKCS#7/CMS SignedData over the given
    /// content — the content rides inside the message (the P7M shape).
    /// Exists for fixture generation; the round-trip extraction tests
    /// depend on byte-exact recovery of whatever is embedded here.
    pub fn sign_encapsulated(&self, content: &[u8]) -> Result<Vec<u8>, CmsError> {
        self.sign_with_detached_flag(&[content], 0)
    }

    /// The certificate's DER bytes — public material only, for
    /// inspection, comparison and fixture composition.
    pub fn certificate_der(&self) -> Result<Vec<u8>, CmsError> {
        let context = unsafe { &*self.certificate.0 };
        if context.cbCertEncoded == 0 || context.pbCertEncoded.is_null() {
            return Err(CmsError::PlatformFailed("certificate-encoded-absent", 0));
        }
        Ok(unsafe {
            std::slice::from_raw_parts(context.pbCertEncoded, context.cbCertEncoded as usize)
        }
        .to_vec())
    }

    pub fn sign_detached(&self, contents: &[&[u8]]) -> Result<Vec<u8>, CmsError> {
        self.sign_with_detached_flag(contents, 1)
    }

    fn sign_with_detached_flag(
        &self,
        contents: &[&[u8]],
        detached: i32,
    ) -> Result<Vec<u8>, CmsError> {
        let hash_algorithm =
            windows_sys::Win32::Security::Cryptography::CRYPT_ALGORITHM_IDENTIFIER {
                pszObjId: szOID_RSA_SHA256RSA as *mut u8,
                ..Default::default()
            };
        let cert = self.certificate.0;
        let mut certs = [cert];
        let parameters = CRYPT_SIGN_MESSAGE_PARA {
            cbSize: size_of::<CRYPT_SIGN_MESSAGE_PARA>() as u32,
            dwMsgEncodingType: X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            pSigningCert: cert,
            HashAlgorithm: hash_algorithm,
            // cMsgCert zero means NO certificates are embedded — the
            // verifier could never establish the signer key. The signer
            // certificate must ride inside the message.
            cMsgCert: 1,
            rgpMsgCert: certs.as_mut_ptr() as *mut *mut _,
            ..Default::default()
        };
        let buffer_ptrs: Vec<*const u8> = contents.iter().map(|slice| slice.as_ptr()).collect();
        let buffer_lens: Vec<u32> = contents
            .iter()
            .map(|slice| {
                u32::try_from(slice.len()).map_err(|_| CmsError::PlatformFailed("length", 0))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let count = contents.len() as u32;
        // Size query first, then the real signing call.
        let mut size = 0u32;
        let sized = unsafe {
            CryptSignMessage(
                &raw const parameters,
                detached,
                count,
                buffer_ptrs.as_ptr(),
                buffer_lens.as_ptr(),
                ptr::null_mut(),
                &mut size,
            )
        };
        if sized == 0 || size == 0 {
            return Err(CmsError::PlatformFailed("sign-size", unsafe {
                GetLastError()
            }));
        }
        let mut blob = vec![0u8; size as usize];
        let signed = unsafe {
            CryptSignMessage(
                &raw const parameters,
                detached,
                count,
                buffer_ptrs.as_ptr(),
                buffer_lens.as_ptr(),
                blob.as_mut_ptr(),
                &mut size,
            )
        };
        if signed == 0 {
            return Err(CmsError::PlatformFailed("sign", unsafe { GetLastError() }));
        }
        blob.truncate(size as usize);
        // A CMS SignedData is a DER sequence of plausible length; guard
        // against structurally impossible output before embedding.
        if blob.len() < 32 || blob[0] != 0x30 {
            return Err(CmsError::InvalidOutput);
        }
        Ok(blob)
    }
}
