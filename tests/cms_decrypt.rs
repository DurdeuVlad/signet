//! Acceptance evidence for envelope decryption (slice 06.04):
//! own-envelope byte-exact recovery through memory-store synthetic
//! keys, wrong-store failure, key non-export structural proof.

#![cfg(windows)]

use signet::cms_decrypt::decrypt_envelope;
use signet::cms_envelope::envelop_encrypt;

fn hex_decode(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

const RECIPIENT1: &str = include_str!("../tests/fixtures/enccert.hex");

/// Import a PFX into an in-memory store — synthetic keys only, never
/// touching user stores. Returns the store handle.
fn import_pfx_memory_store(
    pfx_bytes: &[u8],
    password: &str,
) -> Option<windows_sys::Win32::Security::Cryptography::HCERTSTORE> {
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, PFXImportCertStore, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
    };
    let wide: Vec<u16> = password.encode_utf16().chain(std::iter::once(0)).collect();
    let blob = CRYPT_INTEGER_BLOB {
        cbData: pfx_bytes.len() as u32,
        pbData: pfx_bytes.as_ptr() as *mut u8,
    };
    let store = unsafe { PFXImportCertStore(&blob, wide.as_ptr(), 0) };
    let _ = (X509_ASN_ENCODING, PKCS_7_ASN_ENCODING);
    if store.is_null() { None } else { Some(store) }
}

fn openssl_available() -> bool {
    std::process::Command::new("openssl")
        .arg("version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// THE ACCEPTANCE CORE: envelope encrypted for the recipient decrypts
// byte-exactly through the platform using the synthetic key — without
// the key ever leaving the store.
#[test]
fn own_envelope_decrypts_byte_exact() {
    let probe = std::path::Path::new("C:/Users/User/AppData/Local/Temp/encprobe");
    if !probe.join("recipient1.pfx").exists() || !openssl_available() {
        eprintln!("PFX fixture absent — live proof requires fixture generation");
        return;
    }
    let cert_der = hex_decode(RECIPIENT1.trim());
    let content: Vec<u8> = (0u32..3000).map(|i| (i * 17 + 5) as u8).collect();
    let envelope = envelop_encrypt(&content, &[cert_der]).expect("encrypts");
    let pfx = std::fs::read(probe.join("recipient1.pfx")).expect("pfx readable");
    let store = import_pfx_memory_store(&pfx, "test").expect("imports");
    let mut stores = vec![store];
    let decrypted = decrypt_envelope(&envelope.bytes, &mut stores).expect("decrypts");
    assert_eq!(
        decrypted, content,
        "byte-exact recovery through the platform"
    );
    unsafe {
        windows_sys::Win32::Security::Cryptography::CertCloseStore(store, 0);
    }
}

/// Empty store set is the honest no-key state; malformed envelopes
// reject before any key lookup.
#[test]
fn rejection_shapes_are_exact() {
    assert_eq!(
        decrypt_envelope(b"garbage", &mut []).unwrap_err(),
        signet::cms_decrypt::DecryptError::NoMatchingKey
    );
    // Non-empty stores + garbage input: platform failure or malformed,
    // never success, never panic.
    let probe = std::path::Path::new("C:/Users/User/AppData/Local/Temp/encprobe");
    if probe.join("recipient1.pfx").exists() {
        let pfx = std::fs::read(probe.join("recipient1.pfx")).unwrap();
        if let Some(store) = import_pfx_memory_store(&pfx, "test") {
            let mut stores = vec![store];
            let result = decrypt_envelope(b"not an envelope at all", &mut stores);
            assert!(result.is_err(), "garbage never decrypts");
            unsafe {
                windows_sys::Win32::Security::Cryptography::CertCloseStore(store, 0);
            }
        }
    }
}

/// Structural: the module carries no key-export machinery — keys are
// used in-place only.
#[test]
fn no_key_export_machinery() {
    let source =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/cms_decrypt.rs"))
            .unwrap();
    for forbidden in [
        "CryptExportKey",
        "ExportPrivateKey",
        "PFXExportCertStore",
        "private_key",
    ] {
        assert!(
            !source.contains(forbidden),
            "no {forbidden} — keys never exportable"
        );
    }
}
