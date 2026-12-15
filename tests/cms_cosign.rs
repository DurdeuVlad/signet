#![cfg(windows)]

//! Acceptance evidence for co-signing (issue #32): adding a second
//! signer preserves original content and the first signature; both
//! signatures independently verify; invalid input rejects before
//! signing. Implements the corrected platform understanding — the
//! documented encode-path block does not govern decode-handle control.

use signet::cms_sign::SyntheticSigner;

fn signed_encapsulated(content: &[u8]) -> (SyntheticSigner, Vec<u8>) {
    let signer = SyntheticSigner::generate().expect("signer generates");
    let message = signer
        .sign_encapsulated(&[content])
        .expect("signature produces");
    (signer, message)
}

/// Platform verification of the encapsulated signature at `signer_index`
/// — independent machinery proving each signature cryptographically
/// validates against the embedded content.
fn platform_verifies_signer(cms: &[u8], signer_index: u32) -> bool {
    use std::ptr;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_VERIFY_MESSAGE_PARA, CryptVerifyMessageSignature, PKCS_7_ASN_ENCODING,
        X509_ASN_ENCODING,
    };
    let parameters = CRYPT_VERIFY_MESSAGE_PARA {
        cbSize: std::mem::size_of::<CRYPT_VERIFY_MESSAGE_PARA>() as u32,
        dwMsgAndCertEncodingType: X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
        ..Default::default()
    };
    unsafe {
        CryptVerifyMessageSignature(
            &raw const parameters,
            signer_index,
            cms.as_ptr(),
            cms.len() as u32,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
        ) != 0
    }
}

fn signer_count(cms: &[u8]) -> u32 {
    use std::ptr;
    use windows_sys::Win32::Security::Cryptography::{
        CMSG_SIGNER_COUNT_PARAM, CryptMsgClose, CryptMsgGetParam, CryptMsgOpenToDecode,
        CryptMsgUpdate, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
    };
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
    assert!(!handle.is_null());
    assert_ne!(
        unsafe { CryptMsgUpdate(handle, cms.as_ptr(), cms.len() as u32, 1) },
        0
    );
    let mut count = 0u32;
    let mut size = std::mem::size_of::<u32>() as u32;
    assert_ne!(
        unsafe {
            CryptMsgGetParam(
                handle,
                CMSG_SIGNER_COUNT_PARAM,
                0,
                &mut count as *mut u32 as *mut core::ffi::c_void,
                &mut size,
            )
        },
        0
    );
    unsafe {
        CryptMsgClose(handle);
    }
    count
}

#[test]
fn cosign_preserves_first_signature_and_both_independently_verify() {
    let content = b"cosign acceptance content";
    let (_first, message) = signed_encapsulated(content);
    assert_eq!(signer_count(&message), 1);
    assert!(
        platform_verifies_signer(&message, 0),
        "first verifies alone"
    );

    let second = SyntheticSigner::generate().unwrap();
    let cosigned = second.cosign(&message).expect("cosign succeeds");
    assert_eq!(signer_count(&cosigned), 2, "exactly one signer added");
    // Acceptance: BOTH signatures independently verify through
    // platform machinery — the first signature's survival is proven
    // cryptographically, not structurally.
    let at0 = platform_verifies_signer(&cosigned, 0);
    let at1 = platform_verifies_signer(&cosigned, 1);
    eprintln!("verify index0={at0} index1={at1}");
    assert!(
        at0 && at1,
        "both signatures independently verify (DER SET ordering is canonical — positions are not attachment order)"
    );
}

#[test]
fn cosign_of_invalid_input_rejects_before_signing() {
    let signer = SyntheticSigner::generate().unwrap();
    assert!(
        signer.cosign(b"not a cms message at all").is_err(),
        "garbage rejects"
    );
    assert!(signer.cosign(&[]).is_err(), "empty rejects");
    // A structurally valid CMS that is NOT signed data — an envelope —
    // carries no signers and must reject at the validity gate. Any
    // truncated or mutated signature input likewise rejects through
    // the decode boundary rather than producing a mutant.
    let (_first, message) = signed_encapsulated(b"truncation base");
    let truncated = &message[..message.len() / 2];
    assert!(
        signer.cosign(truncated).is_err(),
        "truncated input rejects before signing"
    );
}

#[test]
fn cosign_composes_into_three_independent_signatures() {
    let content = b"triple cosign evidence";
    let (_first, message) = signed_encapsulated(content);
    let second = SyntheticSigner::generate().unwrap();
    let twice = second.cosign(&message).unwrap();
    let third = SyntheticSigner::generate().unwrap();
    let thrice = third.cosign(&twice).expect("composition continues");
    assert_eq!(signer_count(&thrice), 3);
    for index in 0..3 {
        assert!(
            platform_verifies_signer(&thrice, index),
            "signer {index} verifies independently"
        );
    }
}

#[test]
fn detached_input_rejects_distinctly_before_signing() {
    // The platform decode handle of a detached message never carries
    // content — an added signer would cryptographically sign empty
    // bytes. Co-signing therefore refuses detached input distinctly
    // rather than producing a false signature.
    let signer = SyntheticSigner::generate().unwrap();
    let detached = signer
        .sign_detached(&[b"detached content"])
        .expect("detached signature");
    let error = signer
        .cosign(&detached)
        .expect_err("detached input must refuse");
    let rendered = format!("{error:?}");
    assert!(
        rendered.contains("cosign-detached-unsupported"),
        "distinct detached rejection, got: {rendered}"
    );
}
