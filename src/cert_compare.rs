//! Certificate comparison after a renewal (slice 09.04, case R06):
//! synthetic old and replacement certificates display their public
//! differences — fingerprints, validity windows, issuer/subject — so
//! the user sees exactly what changed. The comparison is inert: it can
//! neither replace a signing identity nor delete anything, because it
//! holds no machinery for either — it reads two byte strings and reports.

#![cfg(windows)]

use serde::Serialize;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompareError {
    /// Either input fails platform certificate decoding.
    CertificateMalformed,
}

impl CompareError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::CertificateMalformed => "certificate-malformed",
        }
    }
}

/// Public fields of one certificate as displayed in a comparison.
#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct CertificatePublicView {
    pub sha256: String,
    pub not_before_epoch: i64,
    pub not_after_epoch: i64,
    pub issuer: String,
    pub subject: String,
    pub serial_hex: String,
}

/// One differing aspect — the pair of public values side by side.
#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct Difference {
    pub field: &'static str,
    pub old_value: String,
    pub new_value: String,
}

#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct ComparisonReport {
    /// False when the byte strings are identical — a "renewal" yielding
    /// the same certificate is displayed as no-change, never celebrated.
    pub certificates_differ: bool,
    pub differences: Vec<Difference>,
    /// Whether the replacement extends validity beyond the old expiry —
    /// displayed as fact, not as validation of the renewal's legitimacy.
    pub validity_extended: bool,
    /// A key or identity change is visible when subject/serial differ —
    /// the report displays it; significance is the user's call.
    pub identity_visible_change: bool,
    // Inertness attestations — asserted, not implied.
    pub signing_identity_replaced: bool,
    pub old_certificate_deleted: bool,
    pub persistent_write: bool,
    pub token_session: bool,
}

fn filetime_to_epoch(filetime: i64) -> i64 {
    filetime / 10_000_000 - 11_644_473_600
}

/// Decode public certificate fields through the platform decoder.
/// Byte strings only — no store, no chain, no key access.
fn public_view(der: &[u8]) -> Option<CertificatePublicView> {
    use sha2::Digest as _;
    use windows_sys::Win32::Security::Cryptography::{
        CERT_NAME_SIMPLE_DISPLAY_TYPE, CertCreateCertificateContext, CertFreeCertificateContext,
        CertGetNameStringW, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
    };
    if der.is_empty() || der.len() > 16 * 1024 {
        return None;
    }
    let context = unsafe {
        CertCreateCertificateContext(
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            der.as_ptr(),
            der.len() as u32,
        )
    };
    if context.is_null() {
        return None;
    }
    let result = (|| {
        let info = unsafe { &*(*context).pCertInfo };
        let filetime = |t: windows_sys::Win32::Foundation::FILETIME| {
            ((t.dwHighDateTime as i64) << 32 | t.dwLowDateTime as i64) / 10_000_000 - 11_644_473_600
        };
        let _ = filetime_to_epoch; // naming note: conversion inlined above
        let name = |issuer: bool| -> String {
            let mut buffer = [0u16; 512];
            let length = unsafe {
                CertGetNameStringW(
                    context,
                    CERT_NAME_SIMPLE_DISPLAY_TYPE,
                    if issuer { 0x1 } else { 0 },
                    std::ptr::null_mut(),
                    buffer.as_mut_ptr(),
                    buffer.len() as u32,
                )
            };
            if length <= 1 {
                return String::new();
            }
            String::from_utf16_lossy(&buffer[..(length - 1) as usize])
        };
        let serial = unsafe {
            std::slice::from_raw_parts(info.SerialNumber.pbData, info.SerialNumber.cbData as usize)
        };
        Some(CertificatePublicView {
            sha256: format!("{:x}", sha2::Sha256::digest(der)),
            not_before_epoch: filetime(info.NotBefore),
            not_after_epoch: filetime(info.NotAfter),
            issuer: name(true),
            subject: name(false),
            serial_hex: serial.iter().rev().map(|b| format!("{b:02x}")).collect(),
        })
    })();
    unsafe {
        CertFreeCertificateContext(context);
    }
    result
}

/// Compare two certificates. Pure: reads two byte strings, reports
/// public differences. The report cannot celebrate a non-renewal —
/// identical inputs yield `certificates_differ: false`.
pub fn compare_certificates(
    old_der: &[u8],
    new_der: &[u8],
) -> Result<ComparisonReport, CompareError> {
    let old = public_view(old_der).ok_or(CompareError::CertificateMalformed)?;
    let new = public_view(new_der).ok_or(CompareError::CertificateMalformed)?;
    let mut differences = Vec::new();
    let mut diff = |field: &'static str, old_value: String, new_value: String| {
        if old_value != new_value {
            differences.push(Difference {
                field,
                old_value,
                new_value,
            });
        }
    };
    diff("sha256", old.sha256.clone(), new.sha256.clone());
    diff(
        "not_before_epoch",
        old.not_before_epoch.to_string(),
        new.not_before_epoch.to_string(),
    );
    diff(
        "not_after_epoch",
        old.not_after_epoch.to_string(),
        new.not_after_epoch.to_string(),
    );
    diff("issuer", old.issuer.clone(), new.issuer.clone());
    diff("subject", old.subject.clone(), new.subject.clone());
    diff("serial_hex", old.serial_hex.clone(), new.serial_hex.clone());
    let certificates_differ = old_der != new_der;
    Ok(ComparisonReport {
        certificates_differ,
        validity_extended: new.not_after_epoch > old.not_after_epoch,
        identity_visible_change: old.subject != new.subject || old.serial_hex != new.serial_hex,
        differences,
        signing_identity_replaced: false,
        old_certificate_deleted: false,
        persistent_write: false,
        token_session: false,
    })
}
