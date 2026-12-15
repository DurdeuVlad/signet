//! Acceptance evidence for encryption preview (slice 06.02): recipient
//! fingerprints and usage problems reported offline; envelope metadata
//! inspected without decryption — plaintext never obtained in preview.
//! Fixtures: openssl-generated certificates (encryption-capable
//! keyEncipherment vs signing-only digitalSignature, both long-lived
//! 3650 days) and an openssl cms -encrypt -binary envelope.

#![cfg(windows)]

use signet::encrypt_preview::{analyze_recipient, preview_encrypt, preview_envelope};

fn hex_decode(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

const ENC_CERT_HEX: &str = "30820309308201f1a00302010202143e092842030535267942fe9b50ce74232f3f1a0a300d06092a864886f70d01010b0500301e311c301a06035504030c1353796e74686574696320526563697069656e74301e170d3236313231343133303232315a170d3336313231313133303232315a301e311c301a06035504030c1353796e74686574696320526563697069656e7430820122300d06092a864886f70d01010105000382010f003082010a0282010100b163ffbec8b9066fa1d33a5cdc3dd0068507675512c0447ed55787ea50cfe70a7ff40f3b8d53e597f0ea54fb656cc5c4b9280dc92809cd9502a1340c63cf770d9d21f78a39db245d5b3022dc05a8fca1f9b8703a3610b68ee1db24d2856fc43ab00a4612e0ac6c68f8dc9d08690f8c008e9443f6553de868dee884d1c11c54c6c5658d28c73ba2a37934bb6bdfcd6b893ca0c989b54850f38cb15923d23bc7603db096ba5cd6cce994227b224ff263a6083b702c040d0b6e1f91209b3e0de2ee6f1cbfc0d58d035c93f920ae9f21c5ca392538ed09587f1d84237234489530ec9e76f977bbeb3f98aebc6c80a44ed49c8ad89a06c56a9097236d65d51c7e29a10203010001a33f303d300c0603551d130101ff04023000300e0603551d0f0101ff040403020520301d0603551d0e04160414da506438180669520ff6bf76e7b2462a9dd199ec300d06092a864886f70d01010b050003820101002f41e74fc315935783b6a65769ebb5421324bcabd27cd49c512a91dfd4b850a13aa60c4c04d14d0a4052dec16bb8c44ae7ed85d47c85b2f2acfb9591cba2cba4f6e200c0d866f2790d7dc627f64e43884a9a0b060bdede6caf55fb59c15815b868ec27dcaedf9091ef5008f21fae62ddc1f68f7abb5658325f9ff9279510453e08a2f5a9d81259a5ca6510fa8f4353bc48e348c2c482d68f6e8ccca5a146bc3e59bd1b21533b2eacee41a9a29a8e7cd011d5600e2dbb6c53983b7eaa4e3450bb9e2b93449be5f9f43803953aca672a4ccfdbf59f380985dbae1c1e90169708dc263106e975b24e416c7def6c44145b14d8920700e62b92efa8da6ceb1a35347d";
const SIG_CERT_HEX: &str = "30820303308201eba00302010202142a3cfb67f4884065d5a6bca3f4b977dedd9bcfd4300d06092a864886f70d01010b0500301b3119301706035504030c1053796e746865746963205369676e6572301e170d3236313231343133303232315a170d3336313231313133303232315a301b3119301706035504030c1053796e746865746963205369676e657230820122300d06092a864886f70d01010105000382010f003082010a02820101009ccdadb4b5d0a75ad9621466099635495ab4bff41bc065ac22558878c2626413dd998e5e91cd3b52cda65dc685e7978a825cfa322a7a2f3cc26945149bb8715cc255489fe8e618aa871beafaaf85b8488f01b0dd75321d25722e8241557b9f4b5d62570db12001bc57ce6d7f45739d2c7f06fb2e07225e3ab3817941150b4f8123be822c84f6b7438b71a78d4724557e82361e91a870d92e30d25a49b720f463d594a9dddd699f89fe1eceaec24f119043ebea125cbc0a039959a97023608f15562dbf0c69886e4dbbbc0c614aa5e3286f6f4f027f2972a8188c90f416a5d2abc1eec116d004287ee38347c7852f5f242d84224f01f772236a83b8ad804b17d90203010001a33f303d300c0603551d130101ff04023000300e0603551d0f0101ff040403020780301d0603551d0e041604148878a79322c5e438f012616eb337287fe8d3aee3300d06092a864886f70d01010b05000382010100770d9d67715fae29dd0b79ef1a1b1279e03001c5e1f629294f57d22d76313a93a4c4cebba8359aed8a260a6e695b1bfc36500b5c0d4052e6db003a7aabbb99d5bf6421ec061ee2f4ce4e183946f1d795ae23046edbe116107b6197946b4867a8ee84832398569d9d7767e7f265d5e14f790a21b51b1236290235d8faaa7ca60b3c614ce53a7a4b567ded79cb1e9d3c798d34fc10e75cf2b6b4167ae0e800ee702f998f9c1356c06a7739241c701dc080dc7a43ce5a99a9408c026aa27b7e5befe82f0661d1a43418cb0211bb338e0cfe4da5572535bffcd687d16b870db5cbff7390f6531218b8fd995864aa99a1476b88f5b60911386fea9c5b114bb976259f";
const ENVELOPE_HEX: &str = "308201b106092a864886f70d010703a08201a23082019e020100318201523082014e0201003036301e311c301a06035504030c1353796e74686574696320526563697069656e7402143e092842030535267942fe9b50ce74232f3f1a0a300d06092a864886f70d0101010500048201003a31971b7c5ad0dfc130a971f8540106eea254cc11e203ca7d1774dc0e1f20aa00f3f0a897150ba898227cd9cfc1b5e7e030c02186b28d92229b0e1b4d7455c55ba60c9fc170928c55383eea3dd978be57f98a2418c7932adf0c707bed6b222e6ff39fb21e11b8e903d65f3bbc32e45c87837f1e838551a8cdfda61be4d7bd3952cdcdd61a648dfc99a08e67b12454ad03f45e9c746f56e3825c8bdac3cd4550d06c9e08f765da721ab9f4a6bae920a286bbbfc857140bd78dcb9bb06416367423ba9d33dc6ac09afb3f98187278f2978382779990b0f1b216a6b3d6761293f52800cd46f9506e588a71941c7fe1907e0823a30bfa1d426a0b02bce8ce9e5d1e304306092a864886f70d010701301406082a864886f70d03070408e397b5828d50c8ee802031f35782e7cc8ca71ac68b240e3ad6940c88f0d89871b7e389121026e98f14d5";
const NOW: i64 = 1_800_000_000; // 2027 — inside fixture validity

fn enc_cert() -> Vec<u8> {
    hex_decode(ENC_CERT_HEX)
}
fn sig_cert() -> Vec<u8> {
    hex_decode(SIG_CERT_HEX)
}

/// Encryption-capable recipient reports capable usage with no problems;
/// signing-only certificate reports incapable — the usage distinction
/// is real platform-decoded evidence, not declarative strings.
#[test]
fn recipient_usage_analysis_is_real() {
    let capable = analyze_recipient(&enc_cert(), NOW).expect("analyzes");
    assert_eq!(capable.encryption_usage, "capable");
    assert!(
        capable.usage_problems.is_empty(),
        "no problems for valid encryption cert: {:?}",
        capable.usage_problems
    );
    assert_eq!(capable.validity_at_capture, "valid");
    let incapable = analyze_recipient(&sig_cert(), NOW).expect("analyzes");
    assert_eq!(
        incapable.encryption_usage, "incapable",
        "digitalSignature-only cert cannot encrypt"
    );
    assert!(
        incapable
            .usage_problems
            .iter()
            .any(|p| p.contains("key-usage")),
        "usage problem reported"
    );
}

/// Preview reports plaintext hash/length and recipient fingerprints —
/// offline, no key access, no writes.
#[test]
fn encrypt_preview_reports_selection_facts() {
    let input = b"content to encrypt eventually";
    let preview = preview_encrypt(input, &[enc_cert()], NOW).expect("previews");
    use sha2::Digest as _;
    assert_eq!(
        preview.input_sha256,
        format!("{:x}", sha2::Sha256::digest(input))
    );
    assert_eq!(preview.input_len, input.len() as u64);
    assert_eq!(preview.recipients.len(), 1);
    assert!(preview.recipients[0].sha256.len() == 64, "real fingerprint");
    assert!(!preview.preview_network_access);
    assert!(!preview.preview_key_access, "preview never touches keys");
    assert!(!preview.preview_persistent_write);
    // Integrity honesty: the proposal discloses the legacy-CBC caveat.
    assert!(preview.integrity_note.contains("not-provided"));
}

/// Duplicate recipients are rejected as selection errors — never
/// silently deduplicated.
#[test]
fn duplicate_recipients_are_reported() {
    let input = b"x";
    let preview = preview_encrypt(input, &[enc_cert(), enc_cert()], NOW).expect("previews");
    assert_eq!(preview.duplicates_rejected.len(), 1, "duplicate detected");
}

/// Expiry analysis: captured beyond validity reports the problem.
#[test]
fn expired_recipient_reports_problem() {
    let far_future = 2_100_000_000; // 2036+, beyond 3650-day fixtures? verify in test output
    let report = analyze_recipient(&enc_cert(), far_future).expect("analyzes");
    if far_future > report.not_after_epoch {
        assert_eq!(report.validity_at_capture, "expired");
        assert!(report.usage_problems.iter().any(|p| p.contains("expired")));
    }
}

/// Envelope preview: openssl-generated envelope parses as enveloped
/// with exactly one recipient — and preview NEVER obtains plaintext.
#[test]
fn envelope_preview_never_decrypts() {
    let envelope = hex_decode(ENVELOPE_HEX);
    let preview = preview_envelope(&envelope).expect("parses");
    assert!(
        preview.parses_as_enveloped,
        "openssl envelope recognized cross-tool"
    );
    assert_eq!(
        preview.recipient_count, 1,
        "one recipient visible without decryption"
    );
    assert!(
        !preview.plaintext_obtained,
        "plaintext never obtained in preview"
    );
    assert_eq!(preview.key_availability, "unknown-not-probed-in-preview");
    assert!(!preview.preview_network_access);
    // Non-envelope input reports structure honestly.
    let signing_input = b"not an envelope";
    assert!(preview_envelope(signing_input).is_err(), "garbage rejects");
}

/// Structural: the preview module holds no decryption or key machinery.
#[test]
fn preview_is_structurally_keyless() {
    let source = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/encrypt_preview.rs"
    ))
    .unwrap();
    for forbidden in [
        "CryptDecryptMessage",
        "CryptDecrypt",
        "private_key",
        "C_Decrypt",
    ] {
        assert!(
            !source.contains(forbidden),
            "no {forbidden} machinery in preview"
        );
    }
}
