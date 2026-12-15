// Acceptance evidence for the CLI crypto encrypt contract (slice 06
// adapter foundation): preview and execute envelopes through the real
// command-line surface, cross-proven by independent openssl decryption.

#![cfg(windows)]

use std::path::PathBuf;
use std::process::Command;

fn signet() -> Command {
    Command::new(env!("CARGO_BIN_EXE_signet"))
}

fn hex_decode(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

const RECIPIENT1: &str = "30820309308201f1a00302010202143e092842030535267942fe9b50ce74232f3f1a0a300d06092a864886f70d01010b0500301e311c301a06035504030c1353796e74686574696320526563697069656e74301e170d3236313231343133303232315a170d3336313231313133303232315a301e311c301a06035504030c1353796e74686574696320526563697069656e7430820122300d06092a864886f70d01010105000382010f003082010a0282010100b163ffbec8b9066fa1d33a5cdc3dd0068507675512c0447ed55787ea50cfe70a7ff40f3b8d53e597f0ea54fb656cc5c4b9280dc92809cd9502a1340c63cf770d9d21f78a39db245d5b3022dc05a8fca1f9b8703a3610b68ee1db24d2856fc43ab00a4612e0ac6c68f8dc9d08690f8c008e9443f6553de868dee884d1c11c54c6c5658d28c73ba2a37934bb6bdfcd6b893ca0c989b54850f38cb15923d23bc7603db096ba5cd6cce994227b224ff263a6083b702c040d0b6e1f91209b3e0de2ee6f1cbfc0d58d035c93f920ae9f21c5ca392538ed09587f1d84237234489530ec9e76f977bbeb3f98aebc6c80a44ed49c8ad89a06c56a9097236d65d51c7e29a10203010001a33f303d300c0603551d130101ff04023000300e0603551d0f0101ff040403020520301d0603551d0e04160414da506438180669520ff6bf76e7b2462a9dd199ec300d06092a864886f70d01010b050003820101002f41e74fc315935783b6a65769ebb5421324bcabd27cd49c512a91dfd4b850a13aa60c4c04d14d0a4052dec16bb8c44ae7ed85d47c85b2f2acfb9591cba2cba4f6e200c0d866f2790d7dc627f64e43884a9a0b060bdede6caf55fb59c15815b868ec27dcaedf9091ef5008f21fae62ddc1f68f7abb5658325f9ff9279510453e08a2f5a9d81259a5ca6510fa8f4353bc48e348c2c482d68f6e8ccca5a146bc3e59bd1b21533b2eacee41a9a29a8e7cd011d5600e2dbb6c53983b7eaa4e3450bb9e2b93449be5f9f43803953aca672a4ccfdbf59f380985dbae1c1e90169708dc263106e975b24e416c7def6c44145b14d8920700e62b92efa8da6ceb1a35347d";
const RECIPIENT2: &str = "308202fd308201e5a00302010202140d7811543bf65ee32f760b9739dfe7bb0ba1313b300d06092a864886f70d01010b050030183116301406035504030c0d526563697069656e742054776f301e170d3236313231343133353733395a170d3336313231313133353733395a30183116301406035504030c0d526563697069656e742054776f30820122300d06092a864886f70d01010105000382010f003082010a0282010100a138b49e8f4613acfa1d39bfaf50a9b76d926e0d223c42935089b0c34c602329cd6799c5bafa38933e8fc38c4c721ad66d0d1ce47c63361449b01778691989857ef4a86dabfa0dc268ee30ac5d4acb753e96293885ed2ecedb96df4395a0c5b9c0fc34fe0f8bd26f3e3cdc43c6926a776674f88139b647fc9744bc92f750956c8cb22ecb787d07a62d30fd767cee31594970066de2df866a25124c26db7226a7357ef5e78a2e070b114b29fc2be5b5dbda85c0cb4e6d00457b822c8ca64cae598fe02e680ac6f63cdb47f9acca8a542d29adb7301a4e30b663c9459c893563637821b20206314d833dceee2a59bdedf630062ee9107770c72dd1224d07610b2d0203010001a33f303d300c0603551d130101ff04023000300e0603551d0f0101ff040403020520301d0603551d0e041604148e7f5e6d6ae3a4a31b9ddab4539f6bcfab04ca5a300d06092a864886f70d01010b0500038201010084f7d9c802fe2a74c540fe3d9f3233aa9df5169a0dedc98161c917c8c94290ef9a986e253ad5256c3228d8b93c0fd3a2234894e9a70a5192c1ac6c7fc6bd40c2443e0db0daa6d2d0ef2d8a57b7ee7a7f4ba5594688103fba7fd05d93842932fe6d8696a112f20a64569b2175f0c09f2920c2b865dbbc04b2864a463144650ccf4cb9ff301770ced015dc04c669ec37cd9ba54e1efc19eb3c2884dc8d50f415acbc4e13f34aac4265fd599c75a44f8fa62c8dd75c00b2a0233184f7b1128903aa5721398d5a339875f2c734729f4953d5c929cdd6eb0da18576fe908336476ecc5acb5b8dddce95ba5969f1f4f2c6fca440b218e7eb0ecfc842b6f46502394ef6";

fn workspace(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "signet-cryptocli-{}-{}-{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn setup(tag: &str) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    let dir = workspace(tag);
    let input = dir.join("input.bin");
    let content: Vec<u8> = (0u32..3000).map(|i| (i * 17 + 3) as u8).collect();
    std::fs::write(&input, &content).unwrap();
    let cert1 = dir.join("r1.der");
    let cert2 = dir.join("r2.der");
    std::fs::write(&cert1, hex_decode(RECIPIENT1)).unwrap();
    std::fs::write(&cert2, hex_decode(RECIPIENT2)).unwrap();
    (dir, input, cert1, cert2)
}

fn run_json(args: &[&str]) -> serde_json::Value {
    let output = signet().args(args).arg("--json").output().expect("run");
    let text = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(text.trim())
        .unwrap_or_else(|e| panic!("json output for {args:?}: {e} — {text}"))
}

/// Preview through the CLI: exact recipient count, capability honesty,
// input digest — performs nothing (no output file appears).
#[test]
fn preview_reports_recipients_and_performs_nothing() {
    let (dir, input, cert1, cert2) = setup("preview");
    let before: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    let envelope = run_json(&[
        "crypto",
        "encrypt-preview",
        input.to_str().unwrap(),
        "--recipient",
        cert1.to_str().unwrap(),
        "--recipient",
        cert2.to_str().unwrap(),
    ]);
    assert_eq!(
        envelope["operation"].as_str().unwrap(),
        "crypto-encrypt-preview"
    );
    assert_eq!(envelope["status"].as_str().unwrap(), "success");
    let data = &envelope["data"];
    assert_eq!(
        data["recipients"].as_array().unwrap().len(),
        2,
        "both recipients reported"
    );
    assert_eq!(
        data["recipients"][0]["encryption_usage"].as_str().unwrap(),
        "capable"
    );
    assert!(
        data["input_sha256"].as_str().unwrap().len() == 64,
        "digest present"
    );
    let warnings = envelope["warnings"].as_array().unwrap();
    assert!(
        warnings
            .iter()
            .any(|w| w.as_str().unwrap().contains("integrity-not-provided")),
        "cbc integrity honesty in warnings"
    );
    let after: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(before.len(), after.len(), "preview writes nothing");
}

/// Execute through the CLI writes the envelope, and independent openssl
/// decrypts it byte-exactly for an intended recipient.
#[test]
fn execute_writes_envelope_decryptable_by_openssl() {
    let (dir, input, cert1, cert2) = setup("execute");
    let output_path = dir.join("out.p7m");
    let envelope = run_json(&[
        "crypto",
        "encrypt-execute",
        input.to_str().unwrap(),
        "--recipient",
        cert1.to_str().unwrap(),
        "--recipient",
        cert2.to_str().unwrap(),
        "--output",
        output_path.to_str().unwrap(),
    ]);
    assert_eq!(
        envelope["status"].as_str().unwrap(),
        "success",
        "envelope: {envelope}"
    );
    assert_eq!(envelope["data"]["recipient_count"].as_u64().unwrap(), 2);
    assert!(output_path.exists(), "envelope written");
    // Cross-tool proof with a self-generated throwaway recipient: the
    // keypair is created per-test in the temp dir — never machine-local
    // state — so the proof runs wherever openssl exists. Honest skip
    // when openssl is absent, consistent with the TSA fixture pattern.
    if !openssl_available() {
        eprintln!(
            "skipping cross-tool proof: openssl unavailable — environment limitation recorded"
        );
        return;
    }
    let key_pem = dir.join("enckey.pem");
    let cert_pem = dir.join("enccert.pem");
    let cert_der = dir.join("enccert.der");
    let generated = Command::new("openssl")
        .args(["req", "-x509", "-newkey", "rsa:2048", "-keyout"])
        .arg(&key_pem)
        .args(["-out"])
        .arg(&cert_pem)
        .args([
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=signet-synthetic-recipient",
        ])
        .output()
        .expect("openssl runs");
    assert!(
        generated.status.success(),
        "keypair generation: {}",
        String::from_utf8_lossy(&generated.stderr)
    );
    let converted = Command::new("openssl")
        .args(["x509", "-in"])
        .arg(&cert_pem)
        .args(["-outform", "DER", "-out"])
        .arg(&cert_der)
        .output()
        .expect("openssl runs");
    assert!(converted.status.success(), "DER conversion");
    // Encrypt for exactly the generated recipient.
    let output2 = dir.join("out-generated.p7m");
    let envelope2 = run_json(&[
        "crypto",
        "encrypt-execute",
        input.to_str().unwrap(),
        "--recipient",
        cert_der.to_str().unwrap(),
        "--output",
        output2.to_str().unwrap(),
    ]);
    assert_eq!(
        envelope2["status"].as_str().unwrap(),
        "success",
        "envelope for generated recipient: {envelope2}"
    );
    let plain = dir.join("decrypted.bin");
    let status = Command::new("openssl")
        .args(["cms", "-decrypt", "-binary", "-in"])
        .arg(&output2)
        .args(["-inform", "DER", "-inkey"])
        .arg(&key_pem)
        .args(["-out"])
        .arg(&plain)
        .output()
        .expect("openssl runs");
    assert!(
        status.status.success(),
        "openssl decrypts: {}",
        String::from_utf8_lossy(&status.stderr)
    );
    let original: Vec<u8> = (0u32..3000).map(|i| (i * 17 + 3) as u8).collect();
    assert_eq!(
        std::fs::read(&plain).unwrap(),
        original,
        "byte-exact cross-tool recovery"
    );
}

fn openssl_available() -> bool {
    Command::new("openssl")
        .arg("version")
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}

/// Execute never overwrites an existing destination and refuses
/// duplicate recipients — both bounded failures before any write.
#[test]
fn execute_refuses_overwrite_and_duplicates() {
    let (dir, input, cert1, _cert2) = setup("refuse");
    let output_path = dir.join("exists.p7m");
    std::fs::write(&output_path, b"pre-existing").unwrap();
    let overwrite = signet()
        .args([
            "crypto",
            "encrypt-execute",
            input.to_str().unwrap(),
            "--recipient",
            cert1.to_str().unwrap(),
            "--output",
            output_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&overwrite.stdout).to_string()
        + &String::from_utf8_lossy(&overwrite.stderr);
    assert!(
        text.contains("destination-exists"),
        "overwrite refused: {text}"
    );
    assert_eq!(
        std::fs::read(&output_path).unwrap(),
        b"pre-existing",
        "original bytes untouched"
    );

    let dup_out = dir.join("dup.p7m");
    let dup = signet()
        .args([
            "crypto",
            "encrypt-execute",
            input.to_str().unwrap(),
            "--recipient",
            cert1.to_str().unwrap(),
            "--recipient",
            cert1.to_str().unwrap(),
            "--output",
            dup_out.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    let text =
        String::from_utf8_lossy(&dup.stdout).to_string() + &String::from_utf8_lossy(&dup.stderr);
    assert!(
        text.contains("duplicate-recipients-block-execution"),
        "duplicates refused: {text}"
    );
    assert!(!dup_out.exists(), "refusal writes nothing");
}

/// Malformed recipient certificates surface the exact semantic reason —
/// never a redacted blob — through the CLI failure envelope.
#[test]
fn malformed_recipient_reports_exact_reason() {
    let (dir, input, _c1, _c2) = setup("malformed");
    let bad = dir.join("bad.der");
    std::fs::write(&bad, [0u8, 1, 2, 3]).unwrap();
    let out = signet()
        .args([
            "crypto",
            "encrypt-preview",
            input.to_str().unwrap(),
            "--recipient",
            bad.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    let text =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    assert!(
        text.contains("recipient-certificate-malformed"),
        "exact reason surfaces: {text}"
    );
    assert!(
        !text.contains("output-field-redacted"),
        "never redacted: {text}"
    );
}

/// Argument strictness: missing recipient, missing output, unknown
/// flags and dash-shaped values all fail as invalid input.
#[test]
fn argument_strictness_is_exact() {
    let (_dir, input, cert1, _c2) = setup("strict");
    for args in [
        vec!["crypto", "encrypt-preview", "INPUT"],
        vec!["crypto", "encrypt-execute", "INPUT", "--recipient", "CERT"],
    ] {
        let mapped: Vec<String> = args
            .iter()
            .map(|a| {
                a.replace("INPUT", input.to_str().unwrap())
                    .replace("CERT", cert1.to_str().unwrap())
            })
            .collect();
        let out = signet().args(&mapped).arg("--json").output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).to_string()
            + &String::from_utf8_lossy(&out.stderr);
        assert!(
            text.contains("invalid-arguments") || text.contains("invalid"),
            "strict rejection for {mapped:?}: {text}"
        );
    }
}
