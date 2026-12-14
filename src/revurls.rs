//! Extraction of revocation responder URLs from certificate extensions.
//!
//! Authority Information Access (OCSP) and CRL Distribution Points entries
//! are decoded through vetted Windows ASN.1 templates and validated against
//! the network endpoint policy before disclosure. Extracted URLs are always
//! untrusted data: disclosure in reports never implies contact, and only the
//! opt-in online retriever may use validated endpoints.

use windows_sys::Win32::Security::Cryptography::{
    CERT_ALT_NAME_INFO, CERT_AUTHORITY_INFO_ACCESS, CERT_CONTEXT, CERT_EXTENSION,
    CRL_DIST_POINTS_INFO, CertCreateCertificateContext, CertFreeCertificateContext,
    PKCS_7_ASN_ENCODING, X509_ASN_ENCODING, X509_AUTHORITY_INFO_ACCESS, X509_CRL_DIST_POINTS,
};

use crate::netpolicy::{self, Endpoint, PolicyRejection};
use crate::revocation::{blob_bytes, decode};

const CERT_ALT_NAME_URL: u32 = 7;
const CRL_DIST_POINT_FULL_NAME: u32 = 1;

/// A responder URL discovered in a certificate extension, with its parse
/// verdict under the strict endpoint policy. Never implies trust or contact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponderUrl {
    pub kind: &'static str,
    pub url: String,
    pub endpoint: Option<Endpoint>,
    pub rejection: Option<PolicyRejection>,
}

fn classify(kind: &'static str, url: String) -> ResponderUrl {
    match netpolicy::parse_endpoint(&url) {
        Ok(endpoint) => ResponderUrl {
            kind,
            url,
            endpoint: Some(endpoint),
            rejection: None,
        },
        Err(rejection) => ResponderUrl {
            kind,
            url,
            endpoint: None,
            rejection: Some(rejection),
        },
    }
}

/// Read URL entries from a decoded alternate-name array; null guards precede
/// every pointer dereference because extension bytes are attacker-controlled.
unsafe fn alt_name_urls(
    info: &CERT_ALT_NAME_INFO,
    kind: &'static str,
    out: &mut Vec<ResponderUrl>,
) {
    if info.rgAltEntry.is_null() || info.cAltEntry == 0 || info.cAltEntry > 64 {
        return;
    }
    for index in 0..info.cAltEntry as isize {
        let entry = unsafe { &*info.rgAltEntry.offset(index) };
        unsafe { entry_url(entry, kind, out) };
    }
}

/// Read a single alternate-name entry as a URL when its choice is URL.
unsafe fn entry_url(
    entry: &windows_sys::Win32::Security::Cryptography::CERT_ALT_NAME_ENTRY,
    kind: &'static str,
    out: &mut Vec<ResponderUrl>,
) {
    if entry.dwAltNameChoice != CERT_ALT_NAME_URL {
        return;
    }
    let wide = unsafe { entry.Anonymous.pwszURL };
    if wide.is_null() {
        return;
    }
    let mut len = 0usize;
    while len < 4096 && unsafe { *wide.add(len) } != 0 {
        len += 1;
    }
    if len == 0 || len >= 4096 {
        return;
    }
    let slice = unsafe { std::slice::from_raw_parts(wide, len) };
    if let Ok(url) = String::from_utf16(slice) {
        out.push(classify(kind, url));
    }
}

/// Extract OCSP and CRL responder URLs from a certificate's extensions.
/// Malformed or absent extensions yield an empty or partial list, never an
/// error: disclosure is best-effort and never authoritative.
pub fn extract_responder_urls(cert_der: &[u8]) -> Vec<ResponderUrl> {
    let mut out = Vec::new();
    let context = unsafe {
        CertCreateCertificateContext(
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            cert_der.as_ptr(),
            cert_der.len() as u32,
        )
    };
    if context.is_null() {
        return out;
    }
    let cert = unsafe { &*(context as *const CERT_CONTEXT) };
    if cert.pCertInfo.is_null() {
        unsafe { CertFreeCertificateContext(context) };
        return out;
    }
    let info = unsafe {
        &*cert
            .pCertInfo
            .cast::<windows_sys::Win32::Security::Cryptography::CERT_INFO>()
    };
    if info.rgExtension.is_null() || info.cExtension == 0 || info.cExtension > 128 {
        unsafe { CertFreeCertificateContext(context) };
        return out;
    }
    for index in 0..info.cExtension as isize {
        let extension = unsafe { &*(info.rgExtension as *const CERT_EXTENSION).offset(index) };
        if extension.pszObjId.is_null() {
            continue;
        }
        let oid = unsafe { std::ffi::CStr::from_ptr(extension.pszObjId.cast()) }.to_bytes();
        let value = blob_bytes(&extension.Value);
        if value.is_empty() {
            continue;
        }
        if oid == b"1.3.6.1.5.5.7.1.1" {
            // Authority Information Access: per-description method OID with a
            // URL location; only the OCSP method is extracted for disclosure.
            if let Some((_keep, access)) =
                decode::<CERT_AUTHORITY_INFO_ACCESS>(X509_AUTHORITY_INFO_ACCESS, value)
            {
                let access = unsafe { &*access };
                if !access.rgAccDescr.is_null() && access.cAccDescr > 0 && access.cAccDescr <= 32 {
                    for entry in 0..access.cAccDescr as isize {
                        let description = unsafe { &*access.rgAccDescr.offset(entry) };
                        if description.pszAccessMethod.is_null() {
                            continue;
                        }
                        let method =
                            unsafe { std::ffi::CStr::from_ptr(description.pszAccessMethod.cast()) }
                                .to_bytes();
                        if method == b"1.3.6.1.5.5.7.48.1" {
                            unsafe { entry_url(&description.AccessLocation, "ocsp", &mut out) };
                        }
                    }
                }
            }
        } else if oid == b"2.5.29.31"
            && let Some((_keep, points)) =
                decode::<CRL_DIST_POINTS_INFO>(X509_CRL_DIST_POINTS, value)
        {
            let points = unsafe { &*points };
            if !points.rgDistPoint.is_null() && points.cDistPoint > 0 && points.cDistPoint <= 32 {
                for entry in 0..points.cDistPoint as isize {
                    let point = unsafe { &*points.rgDistPoint.offset(entry) };
                    if point.DistPointName.dwDistPointNameChoice == CRL_DIST_POINT_FULL_NAME {
                        unsafe {
                            alt_name_urls(&point.DistPointName.Anonymous.FullName, "crl", &mut out)
                        };
                    }
                }
            }
        }
    }
    unsafe { CertFreeCertificateContext(context) };
    out
}
