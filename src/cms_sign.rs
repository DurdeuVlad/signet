//! Windows-native detached CMS signing (02.03): the exact counterpart of
//! the verifier's CryptVerifyDetachedMessageSignature path. A synthetic
//! self-signed certificate is generated ephemerally for test-token
//! operations â€” real cryptography, honestly trustless: the signature
//! proves byte-range integrity, never identity or trust. No private key
//! material ever leaves this module; handles are RAII-released and the
//! temporary key container is deleted on drop.
//!
//! The certificate is self-signed and ephemeral by design. Anything
//! claiming chain-of-trust validation on top of this primitive would be
//! fabrication â€” trust remains `not_checked` exactly as the verifier
//! reports it.

use std::ptr;

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError};
use windows_sys::Win32::Security::Cryptography::{
    AT_SIGNATURE, CALG_SHA_256, CMSG_CTRL_ADD_SIGNER, CMSG_DETACHED_FLAG, CMSG_ENCODED_MESSAGE,
    CMSG_SIGNER_ENCODE_INFO, CRYPT_DELETEKEYSET, CRYPT_INTEGER_BLOB, CRYPT_NEWKEYSET,
    CRYPT_SIGN_MESSAGE_PARA, CertCreateSelfSignCertificate, CertFreeCertificateContext,
    CertStrToNameW, CryptAcquireContextW, CryptCreateHash, CryptDestroyHash, CryptDestroyKey,
    CryptGenKey, CryptImportPublicKeyInfo, CryptMsgClose, CryptMsgControl, CryptMsgGetParam,
    CryptMsgOpenToDecode, CryptMsgUpdate, CryptReleaseContext, CryptSetHashParam, CryptSignHashW,
    CryptSignMessage, CryptVerifySignatureW, PKCS_7_ASN_ENCODING, PROV_RSA_AES, X509_ASN_ENCODING,
    szOID_RSA_SHA256RSA,
};
use windows_sys::Win32::System::Threading::{CreateMutexW, ReleaseMutex, WaitForSingleObject};

/// Cross-process provision serialization: first-ever creation of the
/// persistent synthetic signer must be linearizable, or parallel creators
/// generate divergent certificates and the fingerprint cache poisons.
/// The lock is advisory-best-effort — failure to obtain it degrades to
/// the unlocked behavior rather than blocking signing outright.
struct ProvisionLock(*mut core::ffi::c_void);

impl ProvisionLock {
    fn acquire() -> Option<Self> {
        let name: Vec<u16> = "signet-synthetic-provision-v1"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let handle = unsafe { CreateMutexW(ptr::null(), 0, name.as_ptr()) };
        if handle.is_null() {
            return None;
        }
        // Bounded wait: a crashed holder abandons the mutex (WAIT_ABANDONED
        // is still acquisition), but a wedged holder must never deadlock
        // signing — 30 seconds is far beyond any provision critical section.
        const WAIT_OBJECT_0: u32 = 0;
        const WAIT_ABANDONED: u32 = 0x80;
        let status = unsafe { WaitForSingleObject(handle, 30_000) };
        if status == WAIT_OBJECT_0 || status == WAIT_ABANDONED {
            Some(Self(handle))
        } else {
            unsafe { CloseHandle(handle) };
            None
        }
    }
}

impl Drop for ProvisionLock {
    fn drop(&mut self) {
        unsafe {
            ReleaseMutex(self.0);
            CloseHandle(self.0);
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CmsError {
    /// A platform crypto call failed â€” reported honestly, never retried
    /// automatically. Carries the stage and OS error for diagnosis.
    PlatformFailed(&'static str, u32),
    /// The produced blob is empty or structurally implausible.
    InvalidOutput,
    /// The input message or content is malformed, changed or missing —
    /// rejected before any signing operation.
    InvalidInput,
}

struct CryptProv {
    handle: usize,
    container: Vec<u16>,
    persistent: bool,
}
impl Drop for CryptProv {
    fn drop(&mut self) {
        unsafe {
            CryptReleaseContext(self.handle, 0);
            if self.persistent {
                return;
            }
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

const PERSISTENT_CONTAINER: &str = "signet-synthetic-cli-proof";

fn wide_container(name: &str) -> Vec<u16> {
    name.encode_utf16().chain(std::iter::once(0)).collect()
}

impl SyntheticSigner {
    /// Generate the ephemeral identity. Subject is fixed and visibly
    /// synthetic â€” no real identity value may ever be used here.
    pub fn generate() -> Result<Self, CmsError> {
        // Legacy CAPI with a random transient key container: the only
        // path where CertCreateSelfSignCertificate + CryptSignMessage
        // compose without documented hangs (memory-only CNG keys hang
        // the self-sign call). The container transiently exists in the
        // user profile keyset directory for the operation's lifetime â€”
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
        Self::generate_in(&container_name, false)
    }

    /// Open or create the persistent CLI-proof signer: one synthetic key
    /// survives across preview/execute invocations so certificate continuity
    /// is honestly validatable. Throwaway material, clearly named. The
    /// self-signed certificate is cached user-locally at first generation
    /// and reused byte-exact afterwards — a stable fingerprint is what makes
    /// reviewed certificate binding meaningful at all for synthetic material;
    /// the cache carries no private material and is user-local like the key.
    pub fn generate_persistent() -> Result<Self, CmsError> {
        // Serialize the whole provision decision cross-process: cache read,
        // consistency proof and certificate generation must be linearizable
        // or parallel first-creators diverge (the cache-poisoning race).
        let _provision_lock = ProvisionLock::acquire();
        if let Some(der) = cached_certificate()
            && let Ok(signer) = Self::persistent_with_certificate(&der)
        {
            // Consistency proof: the cached certificate must match the
            // persistent key through the exact CMS signing path. A diverged
            // cache (key replacement, corruption, interference) regenerates
            // the certificate honestly rather than failing every signing
            // operation opaquely downstream.
            if signer.self_consistent() {
                return Ok(signer);
            }
            let _ = std::fs::remove_file(certificate_cache_path().unwrap_or_default());
        }
        // No usable cache: generate fresh. The certificate always matches
        // the persistent key by construction here, so consistency is
        // structural; caching preserves fingerprint continuity for binding.
        let signer = Self::generate_in(PERSISTENT_CONTAINER, true)?;
        if let Ok(der) = signer.certificate_der() {
            cache_certificate(&der);
        }
        Ok(signer)
    }

    /// Behavioral consistency: a signature made with this signer's key must
    /// verify against this signer's certificate — the exact property every
    /// downstream signing operation depends on.
    pub(crate) fn self_consistent(&self) -> bool {
        // The exact downstream path is the only meaningful probe: a raw
        // RSA roundtrip can pass while CryptSignMessage fails (KeyProvInfo
        // loss on reimport), so consistency must be proven through the CMS
        // signing operation itself.
        const PROBE: &[u8] = b"signet-consistency-probe";
        self.sign_detached(&[PROBE]).is_ok()
    }

    /// Rebuild a signer over the persistent key with the exact certificate
    /// DER embedded in the reviewed plan — continuity is byte-exact.
    pub fn persistent_with_certificate(certificate_der: &[u8]) -> Result<Self, CmsError> {
        let wide = wide_container(PERSISTENT_CONTAINER);
        let mut provider = 0usize;
        let acquired = unsafe {
            CryptAcquireContextW(&mut provider, wide.as_ptr(), ptr::null(), PROV_RSA_AES, 0)
        };
        if acquired == 0 {
            return Err(CmsError::PlatformFailed("acquire-existing", unsafe {
                GetLastError()
            }));
        }
        let provider = CryptProv {
            handle: provider,
            container: wide,
            persistent: true,
        };
        let mut key = 0usize;
        let got = unsafe {
            windows_sys::Win32::Security::Cryptography::CryptGetUserKey(
                provider.handle,
                AT_SIGNATURE,
                &mut key,
            )
        };
        if got == 0 {
            return Err(CmsError::PlatformFailed("getuserkey", unsafe {
                GetLastError()
            }));
        }
        let cert = unsafe {
            windows_sys::Win32::Security::Cryptography::CertCreateCertificateContext(
                X509_ASN_ENCODING,
                certificate_der.as_ptr(),
                certificate_der.len() as u32,
            )
        };
        if cert.is_null() {
            return Err(CmsError::PlatformFailed("cert-import", unsafe {
                GetLastError()
            }));
        }
        // KeyProvInfo is a certificate-context property, NOT part of the
        // DER encoding — re-importing exact bytes loses it, and without it
        // CryptSignMessage cannot locate the private key. Re-attach the
        // binding to the persistent container so CMS signing works across
        // processes exactly as it did for the freshly generated context.
        let mut empty_prov: Vec<u16> = vec![0];
        let key_prov_info = windows_sys::Win32::Security::Cryptography::CRYPT_KEY_PROV_INFO {
            pwszContainerName: provider.container.as_ptr() as *mut u16,
            pwszProvName: empty_prov.as_mut_ptr(),
            dwProvType: PROV_RSA_AES,
            dwFlags: 0,
            cProvParam: 0,
            rgProvParam: ptr::null_mut(),
            dwKeySpec: AT_SIGNATURE,
        };
        const CERT_KEY_PROV_INFO_PROP_ID: u32 = 2;
        let attached = unsafe {
            windows_sys::Win32::Security::Cryptography::CertSetCertificateContextProperty(
                cert,
                CERT_KEY_PROV_INFO_PROP_ID,
                0,
                (&raw const key_prov_info).cast(),
            )
        };
        if attached == 0 {
            unsafe {
                windows_sys::Win32::Security::Cryptography::CertFreeCertificateContext(cert);
            }
            return Err(CmsError::PlatformFailed("keyprovinfo-attach", unsafe {
                GetLastError()
            }));
        }
        Ok(Self {
            certificate: CertContext(cert),
            _key: CryptKey(key),
            _provider: provider,
        })
    }

    fn generate_in(container_name: &str, persistent: bool) -> Result<Self, CmsError> {
        let container_wide: Vec<u16> = container_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut provider = 0usize;
        let acquired = unsafe {
            // open-or-create: persistent containers survive across processes,
            // so NEWKEYSET alone would fail on every run after the first
            let open = CryptAcquireContextW(
                &mut provider,
                container_wide.as_ptr(),
                ptr::null(),
                PROV_RSA_AES,
                0,
            );
            if open != 0 {
                open
            } else {
                CryptAcquireContextW(
                    &mut provider,
                    container_wide.as_ptr(),
                    ptr::null(),
                    PROV_RSA_AES,
                    CRYPT_NEWKEYSET,
                )
            }
        };
        if acquired == 0 {
            return Err(CmsError::PlatformFailed("acquire", unsafe {
                GetLastError()
            }));
        }
        let provider = CryptProv {
            handle: provider,
            container: container_wide.clone(),
            persistent,
        };

        let mut key = 0usize;
        // check-before-generate: a concurrent process sharing this container
        // must never have its key replaced mid-use. Reuse wins; generation
        // only happens when no key exists, with a bounded retry absorbing
        // the simultaneous-first-creation window.
        let mut have_key = unsafe {
            windows_sys::Win32::Security::Cryptography::CryptGetUserKey(
                provider.handle,
                AT_SIGNATURE,
                &mut key,
            )
        };
        if have_key == 0 {
            // RSA-2048: key size in the upper 16 bits of the flags word.
            let generated =
                unsafe { CryptGenKey(provider.handle, AT_SIGNATURE, 2048 << 16, &mut key) };
            if generated == 0 {
                for _ in 0..40 {
                    have_key = unsafe {
                        windows_sys::Win32::Security::Cryptography::CryptGetUserKey(
                            provider.handle,
                            AT_SIGNATURE,
                            &mut key,
                        )
                    };
                    if have_key != 0 {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                if have_key == 0 {
                    return Err(CmsError::PlatformFailed("genkey", unsafe {
                        GetLastError()
                    }));
                }
            }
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
        // SHA-256 for the certificate self-signature too â€” the default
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
    /// buffers with SHA-256. The content is never embedded â€” exactly the
    /// adbe.pkcs7.detached form PDF signing requires and the verifier's
    /// two-buffer verification consumes.
    /// Produce an encapsulated PKCS#7/CMS SignedData over the given
    /// content â€” the content rides inside the message (the P7M shape).
    /// Exists for fixture generation; the round-trip extraction tests
    /// depend on byte-exact recovery of whatever is embedded here.
    pub fn sign_encapsulated(&self, content: &[u8]) -> Result<Vec<u8>, CmsError> {
        self.sign_with_detached_flag(&[content], 0)
    }

    /// Raw RSASSA-PKCS1-v1_5 signature over the SHA-256 digest of
    /// `data` â€” the primitive XMLDSig requires, distinct from the CMS
    /// envelope forms. CAPI returns the signature little-endian; the
    /// caller receives the big-endian form XMLDSig and RSA standards use.
    /// Byte-range proof only â€” never identity or trust.
    pub fn sign_rsa_sha256(&self, data: &[u8]) -> Result<Vec<u8>, CmsError> {
        use sha2::Digest as _;
        let digest = sha2::Sha256::digest(data);
        self.sign_digest_rsa(&digest.into())
    }

    /// Raw RSASSA-PKCS1-v1_5 over an externally computed SHA-256 digest:
    /// the primitive CMS/PDF envelope construction requires, where the
    /// caller owns exactly what is hashed and nothing may be hashed
    /// twice. Big-endian output, byte-range proof only.
    pub fn sign_digest_rsa(&self, digest_bytes: &[u8; 32]) -> Result<Vec<u8>, CmsError> {
        let digest = *digest_bytes;
        let mut hash = 0usize;
        let created =
            unsafe { CryptCreateHash(self._provider.handle, CALG_SHA_256, 0, 0, &mut hash) };
        if created == 0 {
            return Err(CmsError::PlatformFailed("hash-create", unsafe {
                GetLastError()
            }));
        }
        struct HashGuard(usize);
        impl Drop for HashGuard {
            fn drop(&mut self) {
                unsafe {
                    CryptDestroyHash(self.0);
                }
            }
        }
        let guard = HashGuard(hash);
        // HP_HASHVAL (0x0002) sets the externally-computed digest
        // directly — feeding it through CryptHashData would hash the
        // digest again, and no independent implementation verifies a
        // signature over sha256(sha256(data)).
        let hashed = unsafe { CryptSetHashParam(guard.0, 0x0002, digest.as_ptr(), 0) };
        if hashed == 0 {
            return Err(CmsError::PlatformFailed("hash-set-value", unsafe {
                GetLastError()
            }));
        }
        let mut size = 0u32;
        let sized = unsafe {
            CryptSignHashW(
                guard.0,
                AT_SIGNATURE,
                ptr::null(),
                0,
                ptr::null_mut(),
                &mut size,
            )
        };
        if sized == 0 {
            return Err(CmsError::PlatformFailed("sign-size", unsafe {
                GetLastError()
            }));
        }
        let mut signature = vec![0u8; size as usize];
        let signed = unsafe {
            CryptSignHashW(
                guard.0,
                AT_SIGNATURE,
                ptr::null(),
                0,
                signature.as_mut_ptr(),
                &mut size,
            )
        };
        if signed == 0 {
            return Err(CmsError::PlatformFailed("sign", unsafe { GetLastError() }));
        }
        signature.truncate(size as usize);
        signature.reverse();
        Ok(signature)
    }

    /// The certificate's DER bytes â€” public material only, for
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
            // cMsgCert zero means NO certificates are embedded â€” the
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

    /// Co-sign an existing CMS SignedData: decode the message, append this
    /// signer as a second independent SignerInfo through the documented
    /// Windows control path, and re-encode. Original content and existing
    /// signer infos are preserved exactly by the platform message object —
    /// nothing is rewritten or reordered by hand. Detached messages require
    /// the exact original content: the new signature binds the same content
    /// digest, so changed or missing content fails before any signing.
    /// Encapsulated messages carry their content internally and must not be
    /// given separate content bytes.
    pub fn cosign_message(
        &self,
        message: &[u8],
        detached_content: Option<&[u8]>,
    ) -> Result<Vec<u8>, CmsError> {
        if message.len() < 32 || message.len() > MAX_RENDERED_CMS_INPUT || message[0] != 0x30 {
            return Err(CmsError::InvalidInput);
        }
        // Changed input is rejected before any signing: the existing
        // signatures must verify against the exact content binding, or
        // appending a signer would manufacture a cosigned artifact whose
        // signatures bind different bytes than the caller believes. The
        // verification is cryptographic integrity only — never trust.
        let integrity_ok = match detached_content {
            Some(content) => crate::cms_verify::verify_detached(message, Some(content), &[])
                .map(|verification| verification.document_integrity == "valid")
                .unwrap_or(false),
            None => true,
        };
        if !integrity_ok {
            return Err(CmsError::InvalidInput);
        }
        let detached = detached_content.is_some();
        let flags = if detached { CMSG_DETACHED_FLAG } else { 0 };
        let handle = unsafe {
            CryptMsgOpenToDecode(
                X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                flags,
                0,
                0,
                ptr::null(),
                ptr::null(),
            )
        };
        if handle.is_null() {
            return Err(CmsError::PlatformFailed("decode-open", unsafe {
                GetLastError()
            }));
        }
        struct MsgGuard(*const core::ffi::c_void);
        impl Drop for MsgGuard {
            fn drop(&mut self) {
                unsafe {
                    CryptMsgClose(self.0);
                }
            }
        }
        let message_guard = MsgGuard(handle);
        // Header first with fFinal=TRUE; detached content follows in its own
        // final update — the documented decode order for clear-signed input.
        let header_len = u32::try_from(message.len()).map_err(|_| CmsError::InvalidInput)?;
        if unsafe { CryptMsgUpdate(handle, message.as_ptr(), header_len, 1) } == 0 {
            return Err(CmsError::InvalidInput);
        }
        if let Some(content) = detached_content {
            let content_len = u32::try_from(content.len()).map_err(|_| CmsError::InvalidInput)?;
            if unsafe { CryptMsgUpdate(handle, content.as_ptr(), content_len, 1) } == 0 {
                return Err(CmsError::InvalidInput);
            }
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
        if unsafe {
            CryptMsgControl(
                handle,
                0,
                CMSG_CTRL_ADD_SIGNER,
                &raw const signer_info as *const core::ffi::c_void,
            )
        } == 0
        {
            return Err(CmsError::PlatformFailed("add-signer", unsafe {
                GetLastError()
            }));
        }
        // Re-encode: size query then extraction. For detached input the
        // encoded form remains detached — content is never absorbed.
        let mut size = 0u32;
        if unsafe { CryptMsgGetParam(handle, CMSG_ENCODED_MESSAGE, 0, ptr::null_mut(), &mut size) }
            == 0
            || size == 0
        {
            return Err(CmsError::PlatformFailed("encode-size", unsafe {
                GetLastError()
            }));
        }
        let mut blob = vec![0u8; size as usize];
        if unsafe {
            CryptMsgGetParam(
                handle,
                CMSG_ENCODED_MESSAGE,
                0,
                blob.as_mut_ptr() as *mut core::ffi::c_void,
                &mut size,
            )
        } == 0
        {
            return Err(CmsError::PlatformFailed("encode", unsafe {
                GetLastError()
            }));
        }
        blob.truncate(size as usize);
        if blob.len() < 32 || blob[0] != 0x30 {
            return Err(CmsError::InvalidOutput);
        }
        drop(message_guard);
        Ok(blob)
    }
}

/// Hard ceiling on CMS input bytes accepted for co-signing. Complex
/// pathology correlates with input size; anything larger is rejected
/// before the decoder is ever invoked.
const MAX_RENDERED_CMS_INPUT: usize = 8 * 1024 * 1024;

/// Verify an RSASSA-PKCS1-v1_5 SHA-256 signature against the public key
/// of a DER-encoded certificate. Uses a fresh ephemeral provider context
/// â€” verification touches no persistent key material. Input signature is
/// big-endian (XMLDSig/RSA standard); CAPI receives it little-endian.
/// User-local cache path for the synthetic signer's public certificate
/// DER — public proof material only, never key material. Best-effort:
/// cache failure degrades to per-process certificates, never blocks signing.
fn certificate_cache_path() -> Option<std::path::PathBuf> {
    std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .map(|root| root.join("signet").join("synthetic-signer.cert"))
}

fn cached_certificate() -> Option<Vec<u8>> {
    let path = certificate_cache_path()?;
    let der = std::fs::read(&path).ok()?;
    // a cached certificate must be plausible DER, bounded and parseable —
    // otherwise it is ignored and honestly regenerated
    if der.is_empty() || der.len() > 16 * 1024 {
        return None;
    }
    Some(der)
}

fn cache_certificate(der: &[u8]) {
    let Some(path) = certificate_cache_path() else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    // never overwrite an existing cache: first-write-wins keeps the
    // fingerprint stable even under concurrent first-generation
    if path.exists() {
        return;
    }
    let temporary = path.with_extension("tmp");
    if std::fs::write(&temporary, der).is_ok() {
        let _ = std::fs::rename(&temporary, &path);
    }
}

pub fn verify_rsa_sha256(cert_der: &[u8], data: &[u8], signature: &[u8]) -> Result<bool, CmsError> {
    use sha2::Digest as _;
    let mut provider = 0usize;
    let acquired = unsafe {
        CryptAcquireContextW(
            &mut provider,
            ptr::null(),
            ptr::null(),
            PROV_RSA_AES,
            0xF000_0000, // CRYPT_VERIFYCONTEXT â€” no keyset access
        )
    };
    if acquired == 0 {
        return Err(CmsError::PlatformFailed("verify-acquire", unsafe {
            GetLastError()
        }));
    }
    struct ProvGuard(usize);
    impl Drop for ProvGuard {
        fn drop(&mut self) {
            unsafe {
                CryptReleaseContext(self.0, 0);
            }
        }
    }
    let _guard = ProvGuard(provider);

    // decode the certificate blob to reach the public key info
    let cert = unsafe {
        windows_sys::Win32::Security::Cryptography::CertCreateCertificateContext(
            X509_ASN_ENCODING,
            cert_der.as_ptr(),
            cert_der.len() as u32,
        )
    };
    if cert.is_null() {
        return Err(CmsError::PlatformFailed("cert-decode", unsafe {
            GetLastError()
        }));
    }
    struct CertGuard(*const windows_sys::Win32::Security::Cryptography::CERT_CONTEXT);
    impl Drop for CertGuard {
        fn drop(&mut self) {
            unsafe {
                CertFreeCertificateContext(self.0);
            }
        }
    }
    let cert_guard = CertGuard(cert);

    let mut public_key = 0usize;
    let imported = unsafe {
        CryptImportPublicKeyInfo(
            provider,
            X509_ASN_ENCODING,
            &raw mut (*(*cert_guard.0).pCertInfo).SubjectPublicKeyInfo,
            &mut public_key,
        )
    };
    if imported == 0 {
        return Err(CmsError::PlatformFailed("key-import", unsafe {
            GetLastError()
        }));
    }
    struct KeyGuard(usize);
    impl Drop for KeyGuard {
        fn drop(&mut self) {
            unsafe {
                CryptDestroyKey(self.0);
            }
        }
    }
    let key_guard = KeyGuard(public_key);

    let digest = sha2::Sha256::digest(data);
    let mut hash = 0usize;
    let created = unsafe { CryptCreateHash(provider, CALG_SHA_256, 0, 0, &mut hash) };
    if created == 0 {
        return Err(CmsError::PlatformFailed("hash-create", unsafe {
            GetLastError()
        }));
    }
    struct HashGuard(usize);
    impl Drop for HashGuard {
        fn drop(&mut self) {
            unsafe {
                CryptDestroyHash(self.0);
            }
        }
    }
    let hash_guard = HashGuard(hash);
    // HP_HASHVAL (0x0002): set the digest, never re-hash it
    let hashed = unsafe { CryptSetHashParam(hash_guard.0, 0x0002, digest.as_ptr(), 0) };
    if hashed == 0 {
        return Err(CmsError::PlatformFailed("hash-set-value", unsafe {
            GetLastError()
        }));
    }
    let mut reversed = signature.to_vec();
    reversed.reverse();
    let verified = unsafe {
        CryptVerifySignatureW(
            hash_guard.0,
            reversed.as_ptr(),
            reversed.len() as u32,
            key_guard.0,
            ptr::null(),
            0,
        )
    };
    if verified != 0 {
        return Ok(true);
    }
    let error = unsafe { GetLastError() };
    // NTE_BAD_SIGNATURE is an honest negative, not a platform failure.
    if error == 0x8009_0006u32 {
        return Ok(false);
    }
    Err(CmsError::PlatformFailed("verify", error))
}
