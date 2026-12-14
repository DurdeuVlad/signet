//! Offline revocation-evidence validation. CRL evidence is accepted only
//! when it is cryptographically signed by the certificate issuer, in scope
//! for that issuer, inside its validity window at evaluation time, and
//! well-formed. Any doubt degrades to unknown - never to good.

use sha1::Sha1;
use sha2::{Digest, Sha256};
use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::Security::Cryptography::{
    CALG_SHA_256, CRYPT_VERIFYCONTEXT, CertCreateCRLContext, CertCreateCertificateContext,
    CertFreeCRLContext, CertFreeCertificateContext, CryptAcquireContextW, CryptCreateHash,
    CryptDecodeObject, CryptDestroyHash, CryptDestroyKey, CryptHashData, CryptImportPublicKeyInfo,
    CryptReleaseContext, CryptVerifyCertificateSignature, CryptVerifySignatureW,
    MS_ENH_RSA_AES_PROV_W, OCSP_BASIC_RESPONSE_INFO, OCSP_BASIC_SIGNED_RESPONSE_INFO,
    OCSP_RESPONSE_INFO, PROV_RSA_AES, X509_ASN_ENCODING,
};

pub struct RevocationVerdict {
    pub status: &'static str,
    pub reasons: Vec<&'static str>,
}

fn verdict(status: &'static str, reasons: &[&'static str]) -> RevocationVerdict {
    RevocationVerdict {
        status,
        reasons: reasons.to_vec(),
    }
}

fn filetime_value(filetime: &FILETIME) -> u64 {
    ((filetime.dwHighDateTime as u64) << 32) | filetime.dwLowDateTime as u64
}

pub(crate) fn blob_bytes(
    blob: &windows_sys::Win32::Security::Cryptography::CRYPT_INTEGER_BLOB,
) -> &[u8] {
    if blob.cbData == 0 || blob.pbData.is_null() {
        return &[];
    }
    unsafe { std::slice::from_raw_parts(blob.pbData, blob.cbData as usize) }
}

struct CertHandle(*mut windows_sys::Win32::Security::Cryptography::CERT_CONTEXT);

impl CertHandle {
    fn create(der: &[u8]) -> Option<Self> {
        let context = unsafe {
            CertCreateCertificateContext(X509_ASN_ENCODING, der.as_ptr(), der.len() as u32)
        };
        if context.is_null() {
            None
        } else {
            Some(Self(context))
        }
    }
}

impl Drop for CertHandle {
    fn drop(&mut self) {
        unsafe { CertFreeCertificateContext(self.0) };
    }
}

/// Evaluate one CRL blob as revocation evidence for `cert_der` issued by
/// `issuer_der`. The CRL must be signed by the issuer certificate, name that
/// issuer exactly, and cover the evaluation time.
pub fn evaluate_crl(crl_der: &[u8], cert_der: &[u8], issuer_der: &[u8]) -> RevocationVerdict {
    let crl =
        unsafe { CertCreateCRLContext(X509_ASN_ENCODING, crl_der.as_ptr(), crl_der.len() as u32) };
    if crl.is_null() {
        return verdict("unknown", &["revocation-evidence-malformed"]);
    }
    let result = evaluate_crl_context(crl, crl_der, cert_der, issuer_der);
    unsafe { CertFreeCRLContext(crl) };
    result
}

fn evaluate_crl_context(
    crl: *mut windows_sys::Win32::Security::Cryptography::CRL_CONTEXT,
    crl_der: &[u8],
    cert_der: &[u8],
    issuer_der: &[u8],
) -> RevocationVerdict {
    let malformed = || verdict("unknown", &["revocation-evidence-malformed"]);
    let info = unsafe { (*crl).pCrlInfo };
    if info.is_null() {
        return malformed();
    }
    let info = unsafe { &*info };
    let Some(issuer) = CertHandle::create(issuer_der) else {
        return verdict("unknown", &["revocation-issuer-unavailable"]);
    };
    let Some(cert) = CertHandle::create(cert_der) else {
        return malformed();
    };
    // Scope: the CRL issuer name must be exactly the issuer certificate subject.
    let issuer_info = unsafe {
        &*issuer
            .0
            .cast::<windows_sys::Win32::Security::Cryptography::CERT_CONTEXT>()
    };
    let issuer_cert_info = unsafe { &*issuer_info.pCertInfo };
    if blob_bytes(&info.Issuer) != blob_bytes(&issuer_cert_info.Subject) {
        return verdict("unknown", &["revocation-evidence-out-of-scope"]);
    }
    // Signature over the CRL bytes must verify with the issuer public key.
    let verified = unsafe {
        CryptVerifyCertificateSignature(
            0,
            X509_ASN_ENCODING,
            crl_der.as_ptr(),
            crl_der.len() as u32,
            &issuer_cert_info.SubjectPublicKeyInfo,
        )
    };
    if verified == 0 {
        return verdict("unknown", &["revocation-evidence-signature-invalid"]);
    }
    // Freshness: the evaluation instant must fall inside the CRL validity
    // window; a missing or passed next update renders evidence stale.
    // FILETIME epochs differ from Unix by 11644473600 seconds in 100ns units.
    let unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|span| span.as_secs())
        .unwrap_or(0);
    let now_value = unix * 10_000_000 + 116_444_736_000_000_000;
    if filetime_value(&info.ThisUpdate) > now_value {
        return verdict("unknown", &["revocation-evidence-not-yet-valid"]);
    }
    let next = filetime_value(&info.NextUpdate);
    if next == 0 || next < now_value {
        return verdict("unknown", &["revocation-evidence-stale"]);
    }
    // Membership: compare target serial against revoked entries byte-exactly.
    let cert_info = unsafe {
        &*cert
            .0
            .cast::<windows_sys::Win32::Security::Cryptography::CERT_CONTEXT>()
    };
    let target_serial = blob_bytes(&unsafe { &*cert_info.pCertInfo }.SerialNumber);
    if info.cCRLEntry > 0 && info.rgCRLEntry.is_null() {
        return malformed();
    }
    let entries = if info.cCRLEntry == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(info.rgCRLEntry, info.cCRLEntry as usize) }
    };
    for entry in entries {
        if blob_bytes(&entry.SerialNumber) == target_serial {
            return verdict("revoked", &["certificate-revoked"]);
        }
    }
    verdict("good", &[])
}

/// Evaluate supplied CRL evidence for the signer certificate. The issuer is
/// located among embedded certificates by exact name matching; only CRLs in
/// scope for that issuer count as evidence. Absent or unusable evidence is
/// unknown - never good and never valid.
pub fn evaluate_evidence(
    signer_der: &[u8],
    embedded: &[Vec<u8>],
    crls: &[Vec<u8>],
    ocsps: &[Vec<u8>],
) -> RevocationVerdict {
    let Some(signer) = CertHandle::create(signer_der) else {
        return verdict("unknown", &["revocation-evidence-unavailable"]);
    };
    let signer_info = unsafe { &*(*signer.0).pCertInfo };
    // Name matching alone never authenticates an issuer: embedded certificates
    // are attacker-controlled, so a candidate must also cryptographically sign
    // the signer certificate before its CRLs count as evidence.
    let issuers: Vec<&Vec<u8>> = embedded
        .iter()
        .filter(|blob| {
            CertHandle::create(blob).is_some_and(|issuer| {
                let info = unsafe { &*(*issuer.0).pCertInfo };
                if blob_bytes(&info.Subject) != blob_bytes(&signer_info.Issuer) {
                    return false;
                }
                unsafe {
                    CryptVerifyCertificateSignature(
                        0,
                        X509_ASN_ENCODING,
                        signer_der.as_ptr(),
                        signer_der.len() as u32,
                        &info.SubjectPublicKeyInfo,
                    ) != 0
                }
            })
        })
        .collect();
    if issuers.is_empty() {
        return verdict("unknown", &["revocation-issuer-unavailable"]);
    }
    // Every verified issuer and in-scope CRL is evaluated; a verified revoked
    // status dominates any good verdict because superseding issuance order is
    // not attacker-proof.
    let mut good = false;
    let mut unknown_reason = "revocation-evidence-unavailable";
    for issuer_der in &issuers {
        for crl in crls {
            let outcome = evaluate_crl(crl, signer_der, issuer_der);
            if outcome
                .reasons
                .contains(&"revocation-evidence-out-of-scope")
            {
                continue;
            }
            if outcome.status == "revoked" {
                return outcome;
            }
            if outcome.status == "good" {
                good = true;
            } else if let Some(reason) = outcome.reasons.first() {
                unknown_reason = reason;
            }
        }
        for ocsp in ocsps {
            let outcome = evaluate_ocsp(ocsp, signer_der, issuer_der);
            if outcome.status == "revoked" {
                return outcome;
            }
            if outcome.status == "good" {
                good = true;
            } else if let Some(reason) = outcome.reasons.first() {
                unknown_reason = reason;
            }
        }
    }
    if good {
        verdict("good", &[])
    } else {
        verdict("unknown", &[unknown_reason])
    }
}

const OCSP_RESPONSE_TEMPLATE: windows_sys::core::PCSTR = 67 as windows_sys::core::PCSTR;
const OCSP_BASIC_SIGNED_TEMPLATE: windows_sys::core::PCSTR = 68 as windows_sys::core::PCSTR;
const OCSP_BASIC_RESPONSE_TEMPLATE: windows_sys::core::PCSTR = 69 as windows_sys::core::PCSTR;

pub(crate) fn decode<T>(
    template: windows_sys::core::PCSTR,
    der: &[u8],
) -> Option<(Vec<u64>, *mut T)> {
    let mut size = 0u32;
    let probe = unsafe {
        CryptDecodeObject(
            X509_ASN_ENCODING,
            template,
            der.as_ptr(),
            der.len() as u32,
            0,
            std::ptr::null_mut(),
            &mut size,
        )
    };
    if probe == 0 || size == 0 {
        return None;
    }
    // u64 backing store guarantees 8-byte alignment for pointer-bearing
    // decoded structures; capacity always covers the exact byte size.
    let mut backing = vec![0u64; (size as usize).div_ceil(8)];
    let decoded = unsafe {
        CryptDecodeObject(
            X509_ASN_ENCODING,
            template,
            der.as_ptr(),
            der.len() as u32,
            0,
            backing.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if decoded == 0 {
        return None;
    }
    // The backing store owns referenced memory; the typed view borrows it.
    let typed = backing.as_mut_ptr().cast::<T>();
    Some((backing, typed))
}

/// Verify an RSA/SHA256 signature over bytes using a certificate public key.
/// Legacy CSP expects signature bytes reversed relative to DER encoding.
fn verify_rsa_sha256(
    public_key_info: &windows_sys::Win32::Security::Cryptography::CERT_PUBLIC_KEY_INFO,
    signed_bytes: &[u8],
    signature: &[u8],
) -> bool {
    let mut provider = 0usize;
    if unsafe {
        CryptAcquireContextW(
            &mut provider,
            std::ptr::null(),
            MS_ENH_RSA_AES_PROV_W,
            PROV_RSA_AES,
            CRYPT_VERIFYCONTEXT,
        )
    } == 0
    {
        return false;
    }
    let result = (|| {
        let mut key = 0usize;
        if unsafe {
            CryptImportPublicKeyInfo(provider, X509_ASN_ENCODING, public_key_info, &mut key)
        } == 0
        {
            return false;
        }
        let verified = (|| {
            let mut hash = 0usize;
            if unsafe { CryptCreateHash(provider, CALG_SHA_256, 0, 0, &mut hash) } == 0 {
                return false;
            }
            let outcome = (|| {
                if unsafe {
                    CryptHashData(hash, signed_bytes.as_ptr(), signed_bytes.len() as u32, 0)
                } == 0
                {
                    return false;
                }
                let mut reversed = signature.to_vec();
                reversed.reverse();
                unsafe {
                    CryptVerifySignatureW(
                        hash,
                        reversed.as_ptr(),
                        reversed.len() as u32,
                        key,
                        std::ptr::null(),
                        0,
                    ) != 0
                }
            })();
            unsafe { CryptDestroyHash(hash) };
            outcome
        })();
        unsafe { CryptDestroyKey(key) };
        verified
    })();
    unsafe { CryptReleaseContext(provider, 0) };
    result
}

fn sha256_of(bytes: &[u8]) -> Vec<u8> {
    Sha256::digest(bytes).to_vec()
}

fn sha1_of(bytes: &[u8]) -> Vec<u8> {
    Sha1::digest(bytes).to_vec()
}

/// Evaluate one OCSP response blob as evidence for `signer_der` issued by
/// `issuer_der`. The response must be successful, signed by the issuer itself
/// (delegated responders are currently rejected as unauthorized), fresh at
/// evaluation time, and carry an entry matching the signer certificate.
pub fn evaluate_ocsp(
    response_der: &[u8],
    signer_der: &[u8],
    issuer_der: &[u8],
) -> RevocationVerdict {
    let malformed = || verdict("unknown", &["revocation-evidence-malformed"]);
    let Some((_keep, outer)) = decode::<OCSP_RESPONSE_INFO>(OCSP_RESPONSE_TEMPLATE, response_der)
    else {
        return malformed();
    };
    let outer = unsafe { &*outer };
    if outer.dwStatus != 0 {
        return verdict("unknown", &["revocation-ocsp-response-unsuccessful"]);
    }
    if outer.pszObjId.is_null() {
        return malformed();
    }
    let oid = unsafe { std::ffi::CStr::from_ptr(outer.pszObjId.cast()) }.to_bytes();
    if oid != b"1.3.6.1.5.5.7.48.1.1" {
        return malformed();
    }
    let basic_der = blob_bytes(&outer.Value);
    let Some((_keep2, signed)) =
        decode::<OCSP_BASIC_SIGNED_RESPONSE_INFO>(OCSP_BASIC_SIGNED_TEMPLATE, basic_der)
    else {
        return malformed();
    };
    let signed = unsafe { &*signed };
    let to_be_signed = blob_bytes(&signed.ToBeSigned);
    let Some((_keep3, response)) =
        decode::<OCSP_BASIC_RESPONSE_INFO>(OCSP_BASIC_RESPONSE_TEMPLATE, to_be_signed)
    else {
        return malformed();
    };
    let response = unsafe { &*response };

    let Some(issuer) = CertHandle::create(issuer_der) else {
        return verdict("unknown", &["revocation-issuer-unavailable"]);
    };
    let Some(signer) = CertHandle::create(signer_der) else {
        return malformed();
    };
    let issuer_info = unsafe { &*(*issuer.0).pCertInfo };
    let signer_info = unsafe { &*(*signer.0).pCertInfo };

    // Responder authorization: the responder identity must match the issuer
    // (by-name or by-key) and the response signature must verify under the
    // issuer public key. Delegated responder validation is not yet supported;
    // such evidence fails these checks and is rejected rather than trusted.
    let name_hash = sha256_of(blob_bytes(&issuer_info.Subject));
    let key_bytes = unsafe {
        std::slice::from_raw_parts(
            issuer_info.SubjectPublicKeyInfo.PublicKey.pbData,
            issuer_info.SubjectPublicKeyInfo.PublicKey.cbData as usize,
        )
    };
    let key_hash = sha256_of(key_bytes);
    let authorized = match response.dwResponderIdChoice {
        1 => {
            let blob = unsafe { &response.Anonymous.ByNameResponderId };
            blob_bytes(blob) == blob_bytes(&issuer_info.Subject)
        }
        2 => {
            let blob = unsafe { &response.Anonymous.ByKeyResponderId };
            blob_bytes(blob) == sha1_of(key_bytes).as_slice()
        }
        _ => false,
    };
    if !authorized {
        return verdict("unknown", &["revocation-ocsp-signer-unauthorized"]);
    }
    let signature = unsafe {
        std::slice::from_raw_parts(
            signed.SignatureInfo.Signature.pbData,
            signed.SignatureInfo.Signature.cbData as usize,
        )
    };
    if !verify_rsa_sha256(&issuer_info.SubjectPublicKeyInfo, to_be_signed, signature) {
        return verdict("unknown", &["revocation-evidence-signature-invalid"]);
    }
    // Entry matching: issuer name hash, issuer key hash and serial must all
    // match the exact signer certificate under the response hash algorithm.
    if response.cResponseEntry == 0 || response.rgResponseEntry.is_null() {
        return verdict("unknown", &["revocation-ocsp-no-matching-response"]);
    }
    let entries = unsafe {
        std::slice::from_raw_parts(response.rgResponseEntry, response.cResponseEntry as usize)
    };
    let mut matched = None;
    for entry in entries {
        let id = &entry.CertId;
        if id.HashAlgorithm.pszObjId.is_null() {
            continue;
        }
        let hash_oid =
            unsafe { std::ffi::CStr::from_ptr(id.HashAlgorithm.pszObjId.cast()) }.to_bytes();
        if hash_oid != b"2.16.840.1.101.3.4.2.1" {
            continue;
        }
        if blob_bytes(&id.IssuerNameHash) == name_hash.as_slice()
            && blob_bytes(&id.IssuerKeyHash) == key_hash.as_slice()
            && blob_bytes(&id.SerialNumber) == blob_bytes(&signer_info.SerialNumber)
        {
            matched = Some(entry);
            break;
        }
    }
    let Some(entry) = matched else {
        return verdict("unknown", &["revocation-ocsp-no-matching-response"]);
    };
    // Freshness window at evaluation time, same semantics as CRL evidence.
    let unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|span| span.as_secs())
        .unwrap_or(0);
    let now_value = unix * 10_000_000 + 116_444_736_000_000_000;
    if filetime_value(&entry.ThisUpdate) > now_value {
        return verdict("unknown", &["revocation-evidence-not-yet-valid"]);
    }
    let next = filetime_value(&entry.NextUpdate);
    if next == 0 || next < now_value {
        return verdict("unknown", &["revocation-evidence-stale"]);
    }
    match entry.dwCertStatus {
        0 => verdict("good", &[]),
        1 => verdict("revoked", &["certificate-revoked"]),
        _ => verdict("unknown", &["revocation-ocsp-status-unknown"]),
    }
}
