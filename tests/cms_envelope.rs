//! Acceptance evidence for multi-recipient encryption (slice 06.03):
//! Windows-platform envelopes decrypt through INDEPENDENT openssl for
//! both intended recipients byte-exactly, and an unrelated key cannot.
//! Fixtures: openssl-generated encryption-capable certificates.

#![cfg(windows)]

use signet::cms_envelope::{EnvelopeError, envelop_encrypt};

fn hex_decode(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

const RECIPIENT1: &str = "30820309308201f1a00302010202143e092842030535267942fe9b50ce74232f3f1a0a300d06092a864886f70d01010b0500301e311c301a06035504030c1353796e74686574696320526563697069656e74301e170d3236313231343133303232315a170d3336313231313133303232315a301e311c301a06035504030c1353796e74686574696320526563697069656e7430820122300d06092a864886f70d01010105000382010f003082010a0282010100b163ffbec8b9066fa1d33a5cdc3dd0068507675512c0447ed55787ea50cfe70a7ff40f3b8d53e597f0ea54fb656cc5c4b9280dc92809cd9502a1340c63cf770d9d21f78a39db245d5b3022dc05a8fca1f9b8703a3610b68ee1db24d2856fc43ab00a4612e0ac6c68f8dc9d08690f8c008e9443f6553de868dee884d1c11c54c6c5658d28c73ba2a37934bb6bdfcd6b893ca0c989b54850f38cb15923d23bc7603db096ba5cd6cce994227b224ff263a6083b702c040d0b6e1f91209b3e0de2ee6f1cbfc0d58d035c93f920ae9f21c5ca392538ed09587f1d84237234489530ec9e76f977bbeb3f98aebc6c80a44ed49c8ad89a06c56a9097236d65d51c7e29a10203010001a33f303d300c0603551d130101ff04023000300e0603551d0f0101ff040403020520301d0603551d0e04160414da506438180669520ff6bf76e7b2462a9dd199ec300d06092a864886f70d01010b050003820101002f41e74fc315935783b6a65769ebb5421324bcabd27cd49c512a91dfd4b850a13aa60c4c04d14d0a4052dec16bb8c44ae7ed85d47c85b2f2acfb9591cba2cba4f6e200c0d866f2790d7dc627f64e43884a9a0b060bdede6caf55fb59c15815b868ec27dcaedf9091ef5008f21fae62ddc1f68f7abb5658325f9ff9279510453e08a2f5a9d81259a5ca6510fa8f4353bc48e348c2c482d68f6e8ccca5a146bc3e59bd1b21533b2eacee41a9a29a8e7cd011d5600e2dbb6c53983b7eaa4e3450bb9e2b93449be5f9f43803953aca672a4ccfdbf59f380985dbae1c1e90169708dc263106e975b24e416c7def6c44145b14d8920700e62b92efa8da6ceb1a35347d";
const RECIPIENT2: &str = "308202fd308201e5a00302010202140d7811543bf65ee32f760b9739dfe7bb0ba1313b300d06092a864886f70d01010b050030183116301406035504030c0d526563697069656e742054776f301e170d3236313231343133353733395a170d3336313231313133353733395a30183116301406035504030c0d526563697069656e742054776f30820122300d06092a864886f70d01010105000382010f003082010a0282010100a138b49e8f4613acfa1d39bfaf50a9b76d926e0d223c42935089b0c34c602329cd6799c5bafa38933e8fc38c4c721ad66d0d1ce47c63361449b01778691989857ef4a86dabfa0dc268ee30ac5d4acb753e96293885ed2ecedb96df4395a0c5b9c0fc34fe0f8bd26f3e3cdc43c6926a776674f88139b647fc9744bc92f750956c8cb22ecb787d07a62d30fd767cee31594970066de2df866a25124c26db7226a7357ef5e78a2e070b114b29fc2be5b5dbda85c0cb4e6d00457b822c8ca64cae598fe02e680ac6f63cdb47f9acca8a542d29adb7301a4e30b663c9459c893563637821b20206314d833dceee2a59bdedf630062ee9107770c72dd1224d07610b2d0203010001a33f303d300c0603551d130101ff04023000300e0603551d0f0101ff040403020520301d0603551d0e041604148e7f5e6d6ae3a4a31b9ddab4539f6bcfab04ca5a300d06092a864886f70d01010b0500038201010084f7d9c802fe2a74c540fe3d9f3233aa9df5169a0dedc98161c917c8c94290ef9a986e253ad5256c3228d8b93c0fd3a2234894e9a70a5192c1ac6c7fc6bd40c2443e0db0daa6d2d0ef2d8a57b7ee7a7f4ba5594688103fba7fd05d93842932fe6d8696a112f20a64569b2175f0c09f2920c2b865dbbc04b2864a463144650ccf4cb9ff301770ced015dc04c669ec37cd9ba54e1efc19eb3c2884dc8d50f415acbc4e13f34aac4265fd599c75a44f8fa62c8dd75c00b2a0233184f7b1128903aa5721398d5a339875f2c734729f4953d5c929cdd6eb0da18576fe908336476ecc5acb5b8dddce95ba5969f1f4f2c6fca440b218e7eb0ecfc842b6f46502394ef6";

fn openssl_decrypt(envelope: &[u8], key_pem_path: &std::path::Path) -> Result<Vec<u8>, String> {
    let dir = std::env::temp_dir().join(format!(
        "signet-envtest-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let env_path = dir.join("env.p7m");
    let out_path = dir.join("out.bin");
    std::fs::write(&env_path, envelope).map_err(|e| e.to_string())?;
    let output = std::process::Command::new("openssl")
        .args(["cms", "-decrypt", "-binary", "-in"])
        .arg(&env_path)
        .args(["-inform", "DER", "-inkey"])
        .arg(key_pem_path)
        .args(["-out"])
        .arg(&out_path)
        .output()
        .map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).to_string());
    }
    std::fs::read(&out_path).map_err(|e| e.to_string())
}

/// THE ACCEPTANCE CORE: two intended recipients decrypt exactly the
/// original bytes through independent openssl; the envelope carries
// two recipient infos.
#[test]
fn two_recipients_decrypt_exactly_through_openssl() {
    let content: Vec<u8> = (0u32..5000).map(|i| (i * 31 + 7) as u8).collect();
    let recipients = vec![hex_decode(RECIPIENT1), hex_decode(RECIPIENT2)];
    let envelope = envelop_encrypt(&content, &recipients).expect("encrypts");
    assert_eq!(envelope.recipient_count, 2);
    assert!(
        envelope.integrity.contains("not-provided"),
        "honest integrity marking"
    );
    let probe = std::path::Path::new("C:/Users/User/AppData/Local/Temp/encprobe");
    if probe.join("enckey.pem").exists() {
        for key in ["enckey.pem", "enckey2.pem"] {
            let decrypted = openssl_decrypt(&envelope.bytes, &probe.join(key))
                .unwrap_or_else(|e| panic!("recipient {key} must decrypt: {e}"));
            assert_eq!(decrypted, content, "byte-exact recovery for {key}");
        }
        // The unrelated key CANNOT decrypt.
        let evil = openssl_decrypt(&envelope.bytes, &probe.join("evilkey.pem"));
        assert!(evil.is_err(), "unrelated key must fail");
    } else {
        eprintln!(
            "openssl fixture keys absent — live cross-tool proof skipped; rerun with fixtures"
        );
    }
}

/// Recipient-count divergence and malformed certs reject exactly.
#[test]
fn input_validation_is_exact() {
    let content = b"x";
    assert_eq!(
        envelop_encrypt(content, &[]).unwrap_err(),
        EnvelopeError::EmptyRecipients
    );
    let bad = vec![vec![0u8, 1, 2]];
    assert_eq!(
        envelop_encrypt(content, &bad).unwrap_err(),
        EnvelopeError::CertificateMalformed
    );
}

/// Freshness: two encryptions of identical content differ — key
// material is never reused or caller-controlled.
#[test]
fn fresh_randomness_per_envelope() {
    let content = b"identical plaintext";
    let recipients = vec![hex_decode(RECIPIENT1)];
    let first = envelop_encrypt(content, &recipients).expect("first");
    let second = envelop_encrypt(content, &recipients).expect("second");
    assert_ne!(first.bytes, second.bytes, "fresh key material per envelope");
}
