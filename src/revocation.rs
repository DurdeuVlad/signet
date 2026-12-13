//! Offline revocation-evidence validation. CRL evidence is accepted only
//! when it is cryptographically signed by the certificate issuer, in scope
//! for that issuer, inside its validity window at evaluation time, and
//! well-formed. Any doubt degrades to unknown - never to good.

use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::Security::Cryptography::{
    CertCreateCRLContext, CertCreateCertificateContext, CertFreeCRLContext,
    CertFreeCertificateContext, CryptVerifyCertificateSignature, X509_ASN_ENCODING,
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

fn blob_bytes(blob: &windows_sys::Win32::Security::Cryptography::CRYPT_INTEGER_BLOB) -> &[u8] {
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
pub fn evaluate_crl_evidence(
    signer_der: &[u8],
    embedded: &[Vec<u8>],
    crls: &[Vec<u8>],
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
    }
    if good {
        verdict("good", &[])
    } else {
        verdict("unknown", &[unknown_reason])
    }
}
