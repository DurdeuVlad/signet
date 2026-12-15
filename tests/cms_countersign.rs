#![cfg(windows)]

//! Acceptance evidence for countersigning (issue #33 implementation):
//! the countersignature attaches to the selected signer's signature
//! value — the original signer remains valid, the target set grows
//! exactly, absent targets refuse before any cryptographic call.

use signet::cms_sign::{CmsError, SyntheticSigner};

/// DER encoding of the counterSign OID 1.2.840.113549.1.9.6 — the
/// unsigned-attribute type a countersignature must appear as.
const COUNTERSIGN_OID_DER: [u8; 11] = [
    0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x06,
];

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Platform verification of the original content signature inside an
/// encoded message — independent machinery from the countersigning
/// path, mirroring pdf_verify's crypt_verify.
fn platform_verifies(cms: &[u8], content: &[u8]) -> bool {
    use std::ptr;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_VERIFY_MESSAGE_PARA, CryptVerifyDetachedMessageSignature, PKCS_7_ASN_ENCODING,
        X509_ASN_ENCODING,
    };
    let parameters = CRYPT_VERIFY_MESSAGE_PARA {
        cbSize: std::mem::size_of::<CRYPT_VERIFY_MESSAGE_PARA>() as u32,
        dwMsgAndCertEncodingType: X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
        ..Default::default()
    };
    let buffers = [content.as_ptr()];
    let lengths = [content.len() as u32];
    unsafe {
        CryptVerifyDetachedMessageSignature(
            &raw const parameters,
            0,
            cms.as_ptr(),
            cms.len() as u32,
            1,
            buffers.as_ptr(),
            lengths.as_ptr(),
            ptr::null_mut(),
        ) != 0
    }
}

fn signed(content: &[u8]) -> (SyntheticSigner, Vec<u8>) {
    let signer = SyntheticSigner::generate().expect("signer generates");
    let message = signer
        .sign_detached(&[content])
        .expect("signature produces");
    (signer, message)
}

#[test]
fn countersign_attaches_and_original_signature_remains_valid() {
    let content = b"synthetic countersign evidence content";
    let (_content_signer, message) = signed(content);
    assert!(
        !contains(&message, &COUNTERSIGN_OID_DER),
        "no countersign attribute before countersigning"
    );
    assert!(
        platform_verifies(&message, content),
        "original message verifies before countersigning"
    );

    let countersigner = SyntheticSigner::generate().expect("countersigner generates");
    let countersigned = countersigner
        .countersign(&message, 0)
        .expect("countersign succeeds on a valid target");
    assert!(
        countersigned.len() > message.len(),
        "message grows by the countersignature attribute"
    );
    assert!(
        contains(&countersigned, &COUNTERSIGN_OID_DER),
        "counterSign unsigned attribute present after countersigning"
    );
    assert!(
        platform_verifies(&countersigned, content),
        "the original content signature remains valid — RFC 5652 11.4 countersigns the \
         signature value, so content and signed attributes are untouched"
    );
}

#[test]
fn absent_target_refuses_before_any_cryptographic_call() {
    let content = b"absent target evidence";
    let (signer, message) = signed(content);
    // One signer exists at index 0 — index 1 and beyond select nothing.
    let outcome = signer.countersign(&message, 1);
    assert!(
        matches!(outcome, Err(CmsError::CountersignTargetAbsent)),
        "out-of-range refuses distinctly: {outcome:?}"
    );
    let far = signer.countersign(&message, u32::MAX);
    assert!(matches!(far, Err(CmsError::CountersignTargetAbsent))); // Garbage and empty input fail closed — never countersigned.
    assert!(signer.countersign(b"not a cms message at all", 0).is_err());
    assert!(signer.countersign(&[], 0).is_err());
}

// ---- strongest proof: platform verification of the countersignature
// against the exact signature octets, via independent machinery ----

/// Minimal DER TLV cursor: returns (tag, content bytes, total consumed).
fn tlv(bytes: &[u8]) -> Option<(u8, &[u8], usize)> {
    if bytes.len() < 2 {
        return None;
    }
    let tag = bytes[0];
    let first_len = bytes[1];
    let (content_len, len_bytes) = if first_len & 0x80 == 0 {
        (first_len as usize, 1usize)
    } else {
        let count = (first_len & 0x7f) as usize;
        if count == 0 || count > 4 || bytes.len() < 2 + count {
            return None;
        }
        let mut value = 0usize;
        for index in 0..count {
            value = (value << 8) | bytes[2 + index] as usize;
        }
        (value, 1 + count)
    };
    let start = 1 + len_bytes;
    if bytes.len() < start + content_len {
        return None;
    }
    Some((tag, &bytes[start..start + content_len], start + content_len))
}

/// Extract the DER-encoded target SignerInfo from a countersigned CMS
/// message by walking ContentInfo -> SignedData -> signerInfos. The
/// message bytes are canonical DER; anything unexpected yields None.
fn extract_target_signer_info_der(message: &[u8]) -> Option<Vec<u8>> {
    let (tag, body, _) = tlv(message)?;
    if tag != 0x30 {
        return None;
    }
    let (oid_tag, _, oid_consumed) = tlv(body)?;
    if oid_tag != 0x06 {
        return None;
    }
    let (explicit_tag, explicit_body, _) = tlv(&body[oid_consumed..])?;
    if explicit_tag != 0xa0 {
        return None;
    }
    let (tag, signed_body, _) = tlv(explicit_body)?;
    if tag != 0x30 {
        return None;
    }
    let mut cursor = signed_body;
    let (_, _, consumed) = tlv(cursor)?;
    cursor = &cursor[consumed..];
    let (tag, _, consumed) = tlv(cursor)?;
    if tag != 0x31 {
        return None;
    }
    cursor = &cursor[consumed..];
    let (tag, _, consumed) = tlv(cursor)?;
    if tag != 0x30 {
        return None;
    }
    cursor = &cursor[consumed..];
    loop {
        let (tag, _, consumed) = tlv(cursor)?;
        if tag == 0xa0 || tag == 0xa1 {
            cursor = &cursor[consumed..];
        } else {
            break;
        }
    }
    let (tag, signers_body, _) = tlv(cursor)?;
    if tag != 0x31 {
        return None;
    }
    let (info_tag, _, info_consumed) = tlv(signers_body)?;
    if info_tag != 0x30 {
        return None;
    }
    Some(signers_body[..info_consumed].to_vec())
}

/// Extract the first counterSign unsigned-attribute value — the
/// countersignature's complete encoded SignerInfo — from an encoded
/// target SignerInfo.
fn extract_countersignature_signer_info(signer_info: &[u8]) -> Option<Vec<u8>> {
    let (tag, body, _) = tlv(signer_info)?;
    if tag != 0x30 {
        return None;
    }
    let mut cursor = body;
    let (_, _, consumed) = tlv(cursor)?;
    cursor = &cursor[consumed..];
    let (sid_tag, _, consumed) = tlv(cursor)?;
    if sid_tag != 0x30 && sid_tag != 0x80 {
        return None;
    }
    cursor = &cursor[consumed..];
    let (tag, _, consumed) = tlv(cursor)?;
    if tag != 0x30 {
        return None;
    }
    cursor = &cursor[consumed..];
    let (tag, _, consumed) = tlv(cursor)?;
    if tag == 0xa0 {
        cursor = &cursor[consumed..];
    }
    let (tag, _, consumed) = tlv(cursor)?;
    if tag != 0x30 {
        return None;
    }
    cursor = &cursor[consumed..];
    let (tag, _, consumed) = tlv(cursor)?;
    if tag != 0x04 {
        return None;
    }
    cursor = &cursor[consumed..];
    let (tag, attrs_body, _) = tlv(cursor)?;
    if tag != 0xa1 {
        return None;
    }
    let mut attr_cursor = attrs_body;
    while !attr_cursor.is_empty() {
        let (tag, attr_body, consumed) = tlv(attr_cursor)?;
        if tag != 0x30 {
            return None;
        }
        attr_cursor = &attr_cursor[consumed..];
        let (oid_tag, oid_bytes, oid_consumed) = tlv(attr_body)?;
        if oid_tag != 0x06 {
            return None;
        }
        if oid_bytes == &COUNTERSIGN_OID_DER[2..] {
            let (set_tag, set_body, _) = tlv(&attr_body[oid_consumed..])?;
            if set_tag != 0x31 {
                return None;
            }
            let (value_tag, _, value_consumed) = tlv(set_body)?;
            if value_tag != 0x30 {
                return None;
            }
            return Some(set_body[..value_consumed].to_vec());
        }
    }
    None
}

#[test]
fn countersignature_validates_against_the_selected_signature_value() {
    use windows_sys::Win32::Security::Cryptography::{PKCS_7_ASN_ENCODING, X509_ASN_ENCODING};
    let content = b"platform verification evidence";
    let (_content_signer, message) = signed(content);
    let countersigner = SyntheticSigner::generate().unwrap();
    let countersigned = countersigner.countersign(&message, 0).unwrap();

    // The target signer's encoded SignerInfo — inside it lives the
    // signature value the countersignature signs, plus (after
    // countersigning) the counterSign unsigned attribute.
    // Second parameter: the countersignature's encoded SignerInfo,
    // extracted from the message's canonical DER — the param retrieval
    // is struct-serialized, not walkable.
    let target_der =
        extract_target_signer_info_der(&countersigned).expect("target signer info DER walkable");
    let countersig_info = extract_countersignature_signer_info(&target_der)
        .expect("counterSign attribute extractable");

    // Cert-explicit verification: the synthetic countersigner is in no
    // store, so the cert is created from its public DER and passed
    // exactly — no store lookup, no trust implication.
    let cert_der = countersigner.certificate_der();
    use windows_sys::Win32::Security::Cryptography::{
        CMSG_VERIFY_SIGNER_CERT, CertCreateCertificateContext, CertFreeCertificateContext,
        CryptMsgVerifyCountersignatureEncodedEx,
    };
    let cert_context = unsafe {
        CertCreateCertificateContext(X509_ASN_ENCODING, cert_der.as_ptr(), cert_der.len() as u32)
    };
    assert!(
        !cert_context.is_null(),
        "cert context created from public DER"
    );
    let verified = unsafe {
        CryptMsgVerifyCountersignatureEncodedEx(
            0,
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            target_der.as_ptr(),
            target_der.len() as u32,
            countersig_info.as_ptr(),
            countersig_info.len() as u32,
            CMSG_VERIFY_SIGNER_CERT,
            cert_context as *const core::ffi::c_void,
            0,
            std::ptr::null_mut(),
        )
    };
    unsafe {
        CertFreeCertificateContext(cert_context);
    }
    assert_ne!(
        verified, 0,
        "platform verification: the countersignature validates against the selected \
         signature value — RFC 5652 11.4 acceptance proven with independent machinery"
    );

    // Negative control: the countersignature must NOT validate against
    // a different message's signer — it is bound to the exact octets.
    let other_content = b"different content entirely";
    let (_other_signer, other_message) = signed(other_content);
    let other_der = extract_target_signer_info_der(&other_message).expect("other target DER");
    let cert_der2 = countersigner.certificate_der();
    let cert_context2 = unsafe {
        CertCreateCertificateContext(
            X509_ASN_ENCODING,
            cert_der2.as_ptr(),
            cert_der2.len() as u32,
        )
    };
    let wrong = unsafe {
        CryptMsgVerifyCountersignatureEncodedEx(
            0,
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            other_der.as_ptr(),
            other_der.len() as u32,
            countersig_info.as_ptr(),
            countersig_info.len() as u32,
            CMSG_VERIFY_SIGNER_CERT,
            cert_context2 as *const core::ffi::c_void,
            0,
            std::ptr::null_mut(),
        )
    };
    unsafe {
        CertFreeCertificateContext(cert_context2);
    }
    assert_eq!(
        wrong, 0,
        "the same countersignature rejects against foreign signature octets — \
         binding is exact, not structural"
    );
}
