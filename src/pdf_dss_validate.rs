//! DSS evidence validation: read embedded evidence back independently
//! and report what it authenticates. The core honesty discipline is
//! separation — missing evidence reports distinctly per class and is
//! never conflated with present-but-invalid or present-and-valid.
//! Chain evaluation runs through the Windows chain engine over a
//! memory store holding ONLY the embedded evidence plus explicitly
//! supplied anchors: closure against embedded evidence is proven
//! without any system-store implication. Honest scope: this validates
//! evidence presence, parse validity and chain closure — revocation
//! freshness and CRL signature verification are later slices, and no
//! pades-b-lt conformance is claimed or implied.

#![cfg(windows)]

use serde::Serialize;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DssValidationError {
    /// Input is not a parseable PDF or is encrypted.
    Unsupported,
}

impl DssValidationError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::Unsupported => "dss-validation-unsupported-document",
        }
    }
}

/// Per-class evidence status. Missing is reported distinctly from
/// present — the acceptance criterion's core requirement.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EvidenceClassReport {
    pub present: bool,
    pub count: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct CertificateVerdict {
    /// The certificate parses as X.509 through the platform.
    pub parses: bool,
    /// The platform chain engine closed a chain terminating at one of
    /// the supplied anchors using only embedded evidence.
    pub chains_to_anchor: bool,
    /// The certificate is self-signed — trivially its own anchor when
    /// anchored byte-exact.
    pub self_signed: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct DssValidation {
    pub dss_present: bool,
    pub certificates: EvidenceClassReport,
    pub crls: EvidenceClassReport,
    pub ocsps: EvidenceClassReport,
    pub certificate_verdicts: Vec<CertificateVerdict>,
    /// Embedded CRLs that parse as X.509 CRL structures through the
    /// platform decoder — count of parse-valid blobs, never a claim
    /// about their signatures (CRL signature verification requires
    /// CRL-issuance fixtures that do not yet exist; recorded honestly).
    pub crls_parse_valid: usize,
}

fn extract_streams(
    document: &lopdf::Document,
    dss: &lopdf::Dictionary,
    key: &[u8],
) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let Ok(array) = dss.get(key).and_then(|object| object.as_array()) else {
        return out;
    };
    for item in array {
        if let Ok(reference) = item.as_reference() {
            if let Ok(stream) = document.get_object(reference).and_then(|o| o.as_stream()) {
                out.push(stream.content.clone());
            }
        }
    }
    out
}

fn cert_parses(der: &[u8]) -> bool {
    use windows_sys::Win32::Security::Cryptography::{
        CertCreateCertificateContext, CertFreeCertificateContext, X509_ASN_ENCODING,
    };
    let context =
        unsafe { CertCreateCertificateContext(X509_ASN_ENCODING, der.as_ptr(), der.len() as u32) };
    if context.is_null() {
        return false;
    }
    unsafe {
        CertFreeCertificateContext(context);
    }
    true
}

fn cert_is_self_signed(der: &[u8]) -> bool {
    use windows_sys::Win32::Security::Cryptography::{
        CertCreateCertificateContext, CertFreeCertificateContext, X509_ASN_ENCODING,
    };
    let context =
        unsafe { CertCreateCertificateContext(X509_ASN_ENCODING, der.as_ptr(), der.len() as u32) };
    if context.is_null() {
        return false;
    }
    let same = unsafe {
        let info = &*(*context).pCertInfo;
        slice(&info.Issuer) == slice(&info.Subject)
    };
    unsafe {
        CertFreeCertificateContext(context);
    }
    same
}

fn crl_parses(der: &[u8]) -> bool {
    use windows_sys::Win32::Security::Cryptography::{
        CertCreateCRLContext, CertFreeCRLContext, X509_ASN_ENCODING,
    };
    let context =
        unsafe { CertCreateCRLContext(X509_ASN_ENCODING, der.as_ptr(), der.len() as u32) };
    if context.is_null() {
        return false;
    }
    unsafe {
        CertFreeCRLContext(context);
    }
    true
}

unsafe fn slice(blob: &windows_sys::Win32::Security::Cryptography::CRYPT_INTEGER_BLOB) -> Vec<u8> {
    unsafe { std::slice::from_raw_parts(blob.pbData, blob.cbData as usize) }.to_vec()
}

/// Chain closure through the platform engine: the memory store holds
/// the embedded evidence plus the supplied anchors; a cert chains when
/// the engine builds a path terminating at an anchor byte-exact.
fn chains_to_anchor(cert_der: &[u8], evidence: &[Vec<u8>], anchors: &[Vec<u8>]) -> bool {
    use std::ptr;
    use windows_sys::Win32::Security::Cryptography::{
        CERT_STORE_ADD_ALWAYS, CERT_STORE_PROV_MEMORY, CertAddEncodedCertificateToStore,
        CertCloseStore, CertCreateCertificateContext, CertFreeCertificateContext,
        CertGetCertificateChain, CertOpenStore, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
    };
    let store =
        unsafe { CertOpenStore(CERT_STORE_PROV_MEMORY, X509_ASN_ENCODING, 0, 0, ptr::null()) };
    if store.is_null() {
        return false;
    }
    let mut ok = true;
    for blob in evidence.iter().chain(anchors.iter()) {
        let added = unsafe {
            CertAddEncodedCertificateToStore(
                store,
                X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                blob.as_ptr(),
                blob.len() as u32,
                CERT_STORE_ADD_ALWAYS,
                ptr::null_mut(),
            )
        };
        if added == 0 {
            ok = false;
            break;
        }
    }
    if ok {
        let context = unsafe {
            CertCreateCertificateContext(
                X509_ASN_ENCODING,
                cert_der.as_ptr(),
                cert_der.len() as u32,
            )
        };
        if context.is_null() {
            ok = false;
        } else {
            let chain_para = windows_sys::Win32::Security::Cryptography::CERT_CHAIN_PARA {
                cbSize: std::mem::size_of::<
                    windows_sys::Win32::Security::Cryptography::CERT_CHAIN_PARA,
                >() as u32,
                ..Default::default()
            };
            let mut chain: *mut windows_sys::Win32::Security::Cryptography::CERT_CHAIN_CONTEXT =
                ptr::null_mut();
            let built = unsafe {
                CertGetCertificateChain(
                    ptr::null_mut(),
                    context,
                    ptr::null(),
                    store,
                    &raw const chain_para,
                    windows_sys::Win32::Security::Cryptography::CERT_CHAIN_DISABLE_AIA,
                    ptr::null(),
                    &mut chain,
                )
            };
            let mut anchored = false;
            if built != 0 && !chain.is_null() {
                // The chain's terminal element must byte-match an
                // anchor — closure is decided by exact bytes, never by
                // name equality or system-store accident.
                unsafe {
                    let chain_ref = &*chain;
                    if chain_ref.cChain > 0 {
                        let simple = &**(chain_ref.rgpChain);
                        if simple.cElement > 0 {
                            let terminal = &**(simple.rgpElement.add(simple.cElement as usize - 1));
                            let cert = &*terminal.pCertContext;
                            let terminal_der = std::slice::from_raw_parts(
                                cert.pbCertEncoded,
                                cert.cbCertEncoded as usize,
                            );
                            anchored = anchors.iter().any(|a| a.as_slice() == terminal_der);
                        }
                    }
                    windows_sys::Win32::Security::Cryptography::CertFreeCertificateChain(chain);
                }
            }
            unsafe {
                CertFreeCertificateContext(context);
            }
            ok = anchored;
        }
    }
    unsafe {
        CertCloseStore(store, 0);
    }
    ok
}

/// Validate the DSS of a PDF independently: structure, per-class
/// presence, per-certificate parse validity and chain closure against
/// the supplied anchors. The anchors are the caller's entire trust
/// policy — byte-exact, never system-store.
pub fn validate_dss(
    input: &[u8],
    anchors: &[Vec<u8>],
) -> Result<DssValidation, DssValidationError> {
    let document = lopdf::Document::load_mem(input).map_err(|_| DssValidationError::Unsupported)?;
    if document.trailer.has(b"Encrypt") {
        return Err(DssValidationError::Unsupported);
    }
    let root = document
        .trailer
        .get(b"Root")
        .ok()
        .and_then(|object| object.as_reference().ok())
        .ok_or(DssValidationError::Unsupported)?;
    let catalog = document
        .get_object(root)
        .map_err(|_| DssValidationError::Unsupported)?
        .as_dict()
        .map_err(|_| DssValidationError::Unsupported)?;
    let Some(dss_ref) = catalog.get(b"DSS").ok().and_then(|o| o.as_reference().ok()) else {
        return Ok(DssValidation {
            dss_present: false,
            certificates: EvidenceClassReport {
                present: false,
                count: 0,
            },
            crls: EvidenceClassReport {
                present: false,
                count: 0,
            },
            ocsps: EvidenceClassReport {
                present: false,
                count: 0,
            },
            certificate_verdicts: Vec::new(),
            crls_parse_valid: 0,
        });
    };
    let dss = document
        .get_object(dss_ref)
        .map_err(|_| DssValidationError::Unsupported)?
        .as_dict()
        .map_err(|_| DssValidationError::Unsupported)?;
    let certs = extract_streams(&document, dss, b"Certs");
    let crls = extract_streams(&document, dss, b"CRLs");
    let ocsps = extract_streams(&document, dss, b"OCSPs");
    let certificate_verdicts = certs
        .iter()
        .map(|der| CertificateVerdict {
            parses: cert_parses(der),
            chains_to_anchor: chains_to_anchor(der, &certs, anchors),
            self_signed: cert_is_self_signed(der),
        })
        .collect();
    Ok(DssValidation {
        dss_present: true,
        certificates: EvidenceClassReport {
            present: dss.get(b"Certs").is_ok(),
            count: certs.len(),
        },
        crls: EvidenceClassReport {
            present: dss.get(b"CRLs").is_ok(),
            count: crls.len(),
        },
        ocsps: EvidenceClassReport {
            present: dss.get(b"OCSPs").is_ok(),
            count: ocsps.len(),
        },
        certificate_verdicts,
        crls_parse_valid: crls.iter().filter(|der| crl_parses(der)).count(),
    })
}
