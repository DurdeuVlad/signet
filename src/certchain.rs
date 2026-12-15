//! Certificate path evaluation for CMS signers using the Windows chain
//! engine. Trust is decided exclusively by byte-exact terminal matching
//! against explicitly configured anchors - never by embedded intermediates
//! or the system root store - per the verification policy contract.

use std::mem;
use std::ptr;

use windows_sys::Win32::Security::Cryptography::{
    CERT_CHAIN_CONTEXT, CERT_CHAIN_DISABLE_AIA, CERT_CHAIN_PARA, CERT_CONTEXT, CERT_INFO,
    CERT_STORE_ADD_ALWAYS, CERT_STORE_PROV_MEMORY, CERT_TRUST_IS_NOT_SIGNATURE_VALID,
    CERT_TRUST_IS_NOT_TIME_NESTED, CERT_TRUST_IS_NOT_TIME_VALID, CMSG_CERT_COUNT_PARAM,
    CMSG_CERT_PARAM, CMSG_SIGNER_CERT_INFO_PARAM, CertAddEncodedCertificateToStore, CertCloseStore,
    CertCreateCertificateContext, CertFreeCertificateChain, CertFreeCertificateContext,
    CertGetCertificateChain, CertOpenStore, CryptMsgClose, CryptMsgGetParam, CryptMsgOpenToDecode,
    CryptMsgUpdate, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
};

pub struct ChainVerdict {
    pub path: &'static str,
    pub reasons: Vec<&'static str>,
}

fn verdict(path: &'static str, reasons: &[&'static str]) -> ChainVerdict {
    ChainVerdict {
        path,
        reasons: reasons.to_vec(),
    }
}

const ENCODING: u32 = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;

/// Decode a trust-anchor file in PEM or DER form into DER bytes.
pub fn decode_anchor(bytes: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(bytes).unwrap_or("");
    if let Some(body) = text
        .split("-----BEGIN CERTIFICATE-----")
        .nth(1)
        .and_then(|rest| rest.split("-----END CERTIFICATE-----").next())
    {
        let digits: String = body.chars().filter(|c| !c.is_whitespace()).collect();
        let mut out = Vec::with_capacity(digits.len() * 3 / 4);
        let mut acc = 0u32;
        let mut bits = 0u32;
        for c in digits.chars() {
            let v = c as u32;
            let six = match c {
                'A'..='Z' => v - 65,
                'a'..='z' => v - 71,
                '0'..='9' => v + 4,
                '+' => 62,
                '/' => 63,
                '=' => break,
                _ => return None,
            };
            acc = (acc << 6) | six;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push((acc >> bits) as u8);
            }
        }
        return if out.len() > 8 { Some(out) } else { None };
    }
    if bytes.first() == Some(&0x30) && bytes.len() > 8 {
        Some(bytes.to_vec())
    } else {
        None
    }
}

/// Extract the signer certificate blob and all embedded certificate blobs
/// from a CMS/PKCS7 blob without trusting or verifying anything. The signer
/// is matched by issuer-and-serial identity against embedded certificates.
pub fn signer_and_certificates(cms: &[u8]) -> Option<(Vec<u8>, Vec<Vec<u8>>)> {
    signer_and_certificates_for(cms, 0)
}

/// Signer-certificate extraction for a specific signer index.
pub fn signer_and_certificates_for(
    cms: &[u8],
    signer_index: u32,
) -> Option<(Vec<u8>, Vec<Vec<u8>>)> {
    let (certificates, signer_info) = extract_certificates(cms, signer_index)?;
    if signer_info.len() < mem::size_of::<CERT_INFO>() {
        return None;
    }
    let wanted = unsafe { &*(signer_info.as_ptr() as *const CERT_INFO) };
    for blob in &certificates {
        let context =
            unsafe { CertCreateCertificateContext(ENCODING, blob.as_ptr(), blob.len() as u32) };
        if context.is_null() {
            continue;
        }
        let info = unsafe { &*(*context).pCertInfo };
        let equal = unsafe {
            let pair_eq = |a: &windows_sys::Win32::Security::Cryptography::CRYPT_INTEGER_BLOB,
                           b: &windows_sys::Win32::Security::Cryptography::CRYPT_INTEGER_BLOB| {
                a.cbData == b.cbData
                    && std::slice::from_raw_parts(a.pbData, a.cbData as usize)
                        == std::slice::from_raw_parts(b.pbData, b.cbData as usize)
            };
            pair_eq(&info.Issuer, &wanted.Issuer)
                && pair_eq(&info.SerialNumber, &wanted.SerialNumber)
        };
        unsafe { CertFreeCertificateContext(context) };
        if equal {
            return Some((blob.clone(), certificates));
        }
    }
    None
}

/// Extract embedded certificate blobs and the signer certificate blob from a
/// CMS/PKCS7 blob without trusting or verifying anything.
fn extract_certificates(cms: &[u8], signer_index: u32) -> Option<(Vec<Vec<u8>>, Vec<u8>)> {
    let message = unsafe { CryptMsgOpenToDecode(ENCODING, 0, 0, 0, ptr::null(), ptr::null()) };
    if message.is_null() {
        return None;
    }
    let result = (|| {
        if unsafe { CryptMsgUpdate(message, cms.as_ptr(), cms.len() as u32, 1) } == 0 {
            return None;
        }
        let count = get_param_u32(message, CMSG_CERT_COUNT_PARAM, 0)?;
        let mut certificates = Vec::new();
        for index in 0..count {
            certificates.push(get_param_bytes(message, CMSG_CERT_PARAM, index)?);
        }
        let signer_info = get_param_bytes(message, CMSG_SIGNER_CERT_INFO_PARAM, signer_index)?;
        Some((certificates, signer_info))
    })();
    unsafe {
        CryptMsgClose(message);
    }
    result
}

fn get_param_u32(message: *mut core::ffi::c_void, param: u32, index: u32) -> Option<u32> {
    let mut size = 0u32;
    if unsafe { CryptMsgGetParam(message, param, index, ptr::null_mut(), &mut size) } == 0 {
        return None;
    }
    let mut buffer = vec![0u8; size as usize];
    if unsafe { CryptMsgGetParam(message, param, index, buffer.as_mut_ptr().cast(), &mut size) }
        == 0
    {
        return None;
    }
    u32::from_le_bytes(buffer[..4].try_into().ok()?).into()
}

fn get_param_bytes(message: *mut core::ffi::c_void, param: u32, index: u32) -> Option<Vec<u8>> {
    let mut size = 0u32;
    if unsafe { CryptMsgGetParam(message, param, index, ptr::null_mut(), &mut size) } == 0 {
        return None;
    }
    let mut buffer = vec![0u8; size as usize];
    if unsafe { CryptMsgGetParam(message, param, index, buffer.as_mut_ptr().cast(), &mut size) }
        == 0
    {
        return None;
    }
    buffer.truncate(size as usize);
    Some(buffer)
}

/// Evaluate the signer certificate path against byte-exact configured anchors.
/// `anchors` are DER-encoded certificates forming the entire trust policy.
pub fn evaluate_path(cms: &[u8], anchors: &[Vec<u8>]) -> ChainVerdict {
    evaluate_path_for_signer(cms, anchors, 0)
}

/// Chain evaluation for a specific signer index — multi-signer CMS
/// verification must never collapse signers into one verdict.
pub fn evaluate_path_for_signer(
    cms: &[u8],
    anchors: &[Vec<u8>],
    signer_index: u32,
) -> ChainVerdict {
    let unknown = |reason| verdict("unknown", &[reason]);
    let Some((certificates, signer_info)) = extract_certificates(cms, signer_index) else {
        return unknown("certificate-extraction-failed");
    };
    if certificates.is_empty() {
        return unknown("certificate-extraction-failed");
    }
    let store = unsafe { CertOpenStore(CERT_STORE_PROV_MEMORY, ENCODING, 0, 0, ptr::null()) };
    if store.is_null() {
        return unknown("certificate-extraction-failed");
    }
    let outcome = evaluate_in_store(store, &certificates, &signer_info, anchors);
    unsafe {
        CertCloseStore(store, 0);
    }
    outcome
}

fn evaluate_in_store(
    store: windows_sys::Win32::Security::Cryptography::HCERTSTORE,
    certificates: &[Vec<u8>],
    signer_info: &[u8],
    anchors: &[Vec<u8>],
) -> ChainVerdict {
    let unknown = || verdict("unknown", &["certificate-extraction-failed"]);
    for blob in certificates.iter().chain(anchors.iter()) {
        let added = unsafe {
            CertAddEncodedCertificateToStore(
                store,
                ENCODING,
                blob.as_ptr(),
                blob.len() as u32,
                CERT_STORE_ADD_ALWAYS,
                ptr::null_mut(),
            )
        };
        if added == 0 {
            return unknown();
        }
    }
    if signer_info.len() < mem::size_of::<CERT_INFO>() {
        return unknown();
    }
    let wanted = unsafe { &*(signer_info.as_ptr() as *const CERT_INFO) };
    let mut signer: *const CERT_CONTEXT = ptr::null();
    for blob in certificates {
        let context =
            unsafe { CertCreateCertificateContext(ENCODING, blob.as_ptr(), blob.len() as u32) };
        if context.is_null() {
            continue;
        }
        let candidate = unsafe { &*context };
        let matches = (unsafe { &*candidate.pCertInfo }) as *const CERT_INFO;
        let candidate_info = unsafe { &*matches };
        let blob_eq =
            |a: windows_sys::Win32::Security::Cryptography::CRYPT_INTEGER_BLOB,
             b: windows_sys::Win32::Security::Cryptography::CRYPT_INTEGER_BLOB| unsafe {
                a.cbData == b.cbData
                    && std::slice::from_raw_parts(a.pbData, a.cbData as usize)
                        == std::slice::from_raw_parts(b.pbData, b.cbData as usize)
            };
        if blob_eq(candidate_info.SerialNumber, wanted.SerialNumber)
            && blob_eq(candidate_info.Issuer, wanted.Issuer)
        {
            signer = context;
            break;
        }
    }
    if signer.is_null() {
        return unknown();
    }
    let chain_para = CERT_CHAIN_PARA {
        cbSize: mem::size_of::<CERT_CHAIN_PARA>() as u32,
        ..Default::default()
    };
    let mut chain: *mut CERT_CHAIN_CONTEXT = ptr::null_mut();
    let built = unsafe {
        CertGetCertificateChain(
            ptr::null_mut(),
            signer,
            ptr::null(),
            store,
            &raw const chain_para,
            CERT_CHAIN_DISABLE_AIA,
            ptr::null(),
            &mut chain,
        )
    };
    if built == 0 || chain.is_null() {
        return verdict("unknown", &["certificate-path-unbuildable"]);
    }
    let outcome = interpret_chain(chain, anchors);
    unsafe {
        CertFreeCertificateChain(chain);
    }
    outcome
}

fn interpret_chain(chain: *mut CERT_CHAIN_CONTEXT, anchors: &[Vec<u8>]) -> ChainVerdict {
    let unknown = || verdict("unknown", &["certificate-path-unbuildable"]);
    let context = unsafe { &*chain };
    if context.cChain == 0 || context.rgpChain.is_null() {
        return unknown();
    }
    let simple = unsafe { &**context.rgpChain };
    if simple.cElement == 0 || simple.rgpElement.is_null() {
        return unknown();
    }
    let status = simple.TrustStatus.dwErrorStatus;
    if status & (CERT_TRUST_IS_NOT_TIME_VALID | CERT_TRUST_IS_NOT_TIME_NESTED) != 0 {
        return verdict("invalid", &["certificate-expired-or-not-yet-valid"]);
    }
    if status & CERT_TRUST_IS_NOT_SIGNATURE_VALID != 0 {
        return verdict("invalid", &["certificate-path-signature-invalid"]);
    }
    // Terminal element decides trust: byte-exact match against configured
    // anchors. Embedded intermediates never become anchors by themselves.
    let terminal = unsafe { &**simple.rgpElement.add(simple.cElement as usize - 1) };
    if terminal.pCertContext.is_null() {
        return unknown();
    }
    let cert = unsafe { &*terminal.pCertContext };
    let bytes =
        unsafe { std::slice::from_raw_parts(cert.pbCertEncoded, cert.cbCertEncoded as usize) };
    if anchors.iter().any(|anchor| anchor.as_slice() == bytes) {
        verdict("trusted", &[])
    } else {
        verdict("untrusted", &["no-configured-trust-anchor"])
    }
}
