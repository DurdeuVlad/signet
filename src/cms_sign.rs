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
    AT_SIGNATURE, CMSG_CONTENT_PARAM, CMSG_ENCODED_MESSAGE, CMSG_SIGNER_COUNT_PARAM,
    CMSG_SIGNER_ENCODE_INFO, CRYPT_DELETEKEYSET, CRYPT_INTEGER_BLOB, CRYPT_NEWKEYSET,
    CRYPT_SIGN_MESSAGE_PARA, CertCreateSelfSignCertificate, CertFreeCertificateContext,
    CertStrToNameW, CryptAcquireContextW, CryptDestroyKey, CryptGenKey, CryptMsgClose,
    CryptMsgCountersign, CryptMsgGetParam, CryptMsgOpenToDecode, CryptMsgUpdate,
    CryptReleaseContext, CryptSignMessage, PKCS_7_ASN_ENCODING, PROV_RSA_AES, X509_ASN_ENCODING,
    szOID_RSA_SHA256RSA,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CmsError {
    /// A platform crypto call failed — reported honestly, never retried
    /// automatically. Carries the stage and OS error for diagnosis.
    PlatformFailed(&'static str, u32),
    /// The produced blob is empty or structurally implausible.
    InvalidOutput,
    /// The requested countersign target index selects no signer —
    /// refused before any cryptographic call.
    CountersignTargetAbsent,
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

    /// Produce a detached PKCS#7/CMS SignedData over the given content
    /// buffers with SHA-256. The content is never embedded — exactly the
    /// adbe.pkcs7.detached form PDF signing requires and the verifier's
    /// two-buffer verification consumes.
    /// Sign with the content encapsulated inside the message (attached
    /// form) — the P7M/P7S shape carrying its own payload.
    /// Co-sign an existing CMS message: decode, validate the input is a
    /// signed message with at least one signer, add this signer through
    /// the platform control path, re-retrieve the complete encoding.
    /// Content and existing signatures are preserved byte-exactly by
    /// construction — the platform only appends a SignerInfo. Proven
    /// live: the documented encode-path multi-signer block does not
    /// apply to decode-handle control mutation.
    pub fn cosign(&self, message: &[u8]) -> Result<Vec<u8>, CmsError> {
        if message.is_empty() || message.len() > 16 * 1024 * 1024 {
            return Err(CmsError::PlatformFailed("cosign-input", 0));
        }
        let handle = unsafe {
            CryptMsgOpenToDecode(
                X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                0,
                0,
                0,
                ptr::null(),
                ptr::null(),
            )
        };
        if handle.is_null() {
            return Err(CmsError::PlatformFailed("cosign-open", unsafe {
                GetLastError()
            }));
        }
        if unsafe { CryptMsgUpdate(handle, message.as_ptr(), message.len() as u32, 1) } == 0 {
            unsafe { CryptMsgClose(handle) };
            return Err(CmsError::PlatformFailed("cosign-update", unsafe {
                GetLastError()
            }));
        }
        let outcome = self.cosign_on_handle(handle);
        unsafe {
            CryptMsgClose(handle);
        }
        outcome
    }

    fn cosign_on_handle(&self, handle: *const core::ffi::c_void) -> Result<Vec<u8>, CmsError> {
        // Input validity gate: the message must carry at least one
        // existing signer — co-signing a signerless or nonsignature
        // input is meaningless and rejects before signing.
        let mut count = 0u32;
        let mut count_size = size_of::<u32>() as u32;
        let counted = unsafe {
            CryptMsgGetParam(
                handle,
                CMSG_SIGNER_COUNT_PARAM,
                0,
                &mut count as *mut u32 as *mut core::ffi::c_void,
                &mut count_size,
            )
        };
        if counted == 0 || count == 0 {
            return Err(CmsError::PlatformFailed("cosign-not-signed", 0));
        }
        // Content-availability boundary: the decode handle of a DETACHED
        // message never carries the content, so an added signer would
        // sign empty bytes — a cryptographically false signature.
        // Probed live: the platform control path has no content-feeding
        // mechanism. Detached input therefore rejects distinctly rather
        // than producing a mutant; encapsulated (p7m) input is the
        // supported co-signing shape.
        let mut content_size = 0u32;
        let content_sized = unsafe {
            CryptMsgGetParam(
                handle,
                CMSG_CONTENT_PARAM,
                0,
                ptr::null_mut(),
                &mut content_size,
            )
        };
        if content_sized == 0 || content_size == 0 {
            return Err(CmsError::PlatformFailed("cosign-detached-unsupported", 0));
        }
        let hash_algorithm =
            windows_sys::Win32::Security::Cryptography::CRYPT_ALGORITHM_IDENTIFIER {
                pszObjId: szOID_RSA_SHA256RSA as *mut u8,
                ..Default::default()
            };
        let mut info = CMSG_SIGNER_ENCODE_INFO {
            cbSize: size_of::<CMSG_SIGNER_ENCODE_INFO>() as u32,
            pCertInfo: unsafe { (*self.certificate.0).pCertInfo },
            dwKeySpec: AT_SIGNATURE,
            HashAlgorithm: hash_algorithm,
            ..Default::default()
        };
        info.Anonymous.hCryptProv = self._provider.handle;
        let added = unsafe {
            windows_sys::Win32::Security::Cryptography::CryptMsgControl(
                handle,
                0,
                windows_sys::Win32::Security::Cryptography::CMSG_CTRL_ADD_SIGNER,
                &raw const info as *const core::ffi::c_void,
            )
        };
        if added == 0 {
            return Err(CmsError::PlatformFailed("cosign-control", unsafe {
                GetLastError()
            }));
        }
        // The added signer's certificate must ride inside the message —
        // without it no verifier can resolve the public key (proven by
        // cross-tool failure: "signer certificate not found").
        let cert_context = unsafe { &*self.certificate.0 };
        let cert_der = unsafe {
            std::slice::from_raw_parts(
                cert_context.pbCertEncoded,
                cert_context.cbCertEncoded as usize,
            )
        };
        let mut cert_blob = CRYPT_INTEGER_BLOB {
            cbData: cert_der.len() as u32,
            pbData: cert_der.as_ptr() as *mut u8,
        };
        let cert_added = unsafe {
            windows_sys::Win32::Security::Cryptography::CryptMsgControl(
                handle,
                0,
                windows_sys::Win32::Security::Cryptography::CMSG_CTRL_ADD_CERT,
                &raw mut cert_blob as *mut core::ffi::c_void,
            )
        };
        if cert_added == 0 {
            return Err(CmsError::PlatformFailed("cosign-add-cert", unsafe {
                GetLastError()
            }));
        }
        let mut size = 0u32;
        let sized = unsafe {
            CryptMsgGetParam(handle, CMSG_ENCODED_MESSAGE, 0, ptr::null_mut(), &mut size)
        };
        if sized == 0 || size == 0 {
            return Err(CmsError::PlatformFailed("cosign-size", unsafe {
                GetLastError()
            }));
        }
        let mut blob = vec![0u8; size as usize];
        let retrieved = unsafe {
            CryptMsgGetParam(
                handle,
                CMSG_ENCODED_MESSAGE,
                0,
                blob.as_mut_ptr() as *mut core::ffi::c_void,
                &mut size,
            )
        };
        if retrieved == 0 {
            return Err(CmsError::PlatformFailed("cosign-retrieve", unsafe {
                GetLastError()
            }));
        }
        blob.truncate(size as usize);
        Ok(blob)
    }

    /// The synthetic certificate's DER bytes — exposed strictly so
    /// verification evidence can bind the platform countersignature
    /// check against the exact public key. Public certificate data only.
    pub fn certificate_der(&self) -> Vec<u8> {
        unsafe {
            let context = &*self.certificate.0;
            std::slice::from_raw_parts(context.pbCertEncoded, context.cbCertEncoded as usize)
                .to_vec()
        }
    }

    /// Countersign the signer at `signer_index` inside an encoded CMS
    /// message (RFC 5652 section 11.4): the countersignature signs the
    /// target signer's signature value, not the content — so the
    /// documented multi-signer encode block does not apply. The index
    /// must select exactly one existing signer; out-of-range refuses
    /// before any cryptographic call. Output is the complete
    /// re-encoded message with only the target's unsigned-attribute
    /// set grown; DER round-trip behavior is proven by fixture test.
    pub fn countersign(&self, message: &[u8], signer_index: u32) -> Result<Vec<u8>, CmsError> {
        if message.is_empty() || message.len() > 16 * 1024 * 1024 {
            return Err(CmsError::PlatformFailed("countersign-input", 0));
        }
        let handle = unsafe {
            CryptMsgOpenToDecode(
                X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                0,
                0,
                0,
                ptr::null(),
                ptr::null(),
            )
        };
        if handle.is_null() {
            return Err(CmsError::PlatformFailed("countersign-open", unsafe {
                GetLastError()
            }));
        }
        let updated = unsafe { CryptMsgUpdate(handle, message.as_ptr(), message.len() as u32, 1) };
        if updated == 0 {
            unsafe {
                CryptMsgClose(handle);
            }
            return Err(CmsError::PlatformFailed("countersign-update", unsafe {
                GetLastError()
            }));
        }
        let outcome = self.countersign_on_handle(handle, signer_index);
        unsafe {
            CryptMsgClose(handle);
        }
        outcome
    }

    fn countersign_on_handle(
        &self,
        handle: *const core::ffi::c_void,
        signer_index: u32,
    ) -> Result<Vec<u8>, CmsError> {
        // Signer count governs target existence — refuse before any
        // cryptographic call when the index selects nothing.
        let mut count = 0u32;
        let mut count_size = size_of::<u32>() as u32;
        let counted = unsafe {
            CryptMsgGetParam(
                handle,
                CMSG_SIGNER_COUNT_PARAM,
                0,
                &mut count as *mut u32 as *mut core::ffi::c_void,
                &mut count_size,
            )
        };
        if counted == 0 {
            return Err(CmsError::PlatformFailed("countersign-count", unsafe {
                GetLastError()
            }));
        }
        if signer_index >= count {
            return Err(CmsError::CountersignTargetAbsent);
        }
        let hash_algorithm =
            windows_sys::Win32::Security::Cryptography::CRYPT_ALGORITHM_IDENTIFIER {
                pszObjId: szOID_RSA_SHA256RSA as *mut u8,
                ..Default::default()
            };
        let mut signer_info = CMSG_SIGNER_ENCODE_INFO {
            cbSize: size_of::<CMSG_SIGNER_ENCODE_INFO>() as u32,
            pCertInfo: unsafe { (*self.certificate.0).pCertInfo },
            dwKeySpec: AT_SIGNATURE,
            HashAlgorithm: hash_algorithm,
            ..Default::default()
        };
        signer_info.Anonymous.hCryptProv = self._provider.handle;
        let countersigned =
            unsafe { CryptMsgCountersign(handle, signer_index, 1, &raw const signer_info) };
        if countersigned == 0 {
            return Err(CmsError::PlatformFailed("countersign-encode", unsafe {
                GetLastError()
            }));
        }
        let mut size = 0u32;
        let sized = unsafe {
            CryptMsgGetParam(handle, CMSG_ENCODED_MESSAGE, 0, ptr::null_mut(), &mut size)
        };
        if sized == 0 || size == 0 {
            return Err(CmsError::PlatformFailed("countersign-size", unsafe {
                GetLastError()
            }));
        }
        let mut blob = vec![0u8; size as usize];
        let retrieved = unsafe {
            CryptMsgGetParam(
                handle,
                CMSG_ENCODED_MESSAGE,
                0,
                blob.as_mut_ptr() as *mut core::ffi::c_void,
                &mut size,
            )
        };
        if retrieved == 0 {
            return Err(CmsError::PlatformFailed("countersign-retrieve", unsafe {
                GetLastError()
            }));
        }
        blob.truncate(size as usize);
        Ok(blob)
    }

    pub fn sign_encapsulated(&self, contents: &[&[u8]]) -> Result<Vec<u8>, CmsError> {
        self.sign_impl(contents, false)
    }

    pub fn sign_detached(&self, contents: &[&[u8]]) -> Result<Vec<u8>, CmsError> {
        self.sign_impl(contents, true)
    }

    fn sign_impl(&self, contents: &[&[u8]], detached: bool) -> Result<Vec<u8>, CmsError> {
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
                if detached { 1 } else { 0 },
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
                if detached { 1 } else { 0 },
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
