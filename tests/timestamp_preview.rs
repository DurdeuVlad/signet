//! Acceptance evidence for offline timestamp readiness preview
//! (slice 03.01): source hash, profile, TSA identity, network
//! destination and unknown entitlement reported; no output yields a
//! non-executable plan; zero token/network/write side effects (T01).

#![cfg(windows)]

use signet::plan::CanonicalPlan;
use signet::timestamp_preview::{TimestampPreviewError, preview_timestamp};

fn unique_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "signet-tsprev-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

const ENDPOINT: &str = "https://tsa.example.test/rfc3161";

/// T01: offline preview with no output path — non-executable, accurate
/// unknowns, zero persistent output created anywhere.
#[test]
fn offline_preview_without_output_is_non_executable() {
    let dir = unique_dir("noout");
    let input = dir.join("doc.pdf");
    std::fs::write(&input, b"%PDF-1.4 fixture bytes").unwrap();
    let before: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();

    let (preview, plan) = preview_timestamp(&input, None, "pades-b-t", ENDPOINT, 2_000_000_000)
        .expect("preview builds");

    assert!(!preview.executable);
    assert_eq!(
        preview.non_executable_reason.as_deref(),
        Some("output-required")
    );
    assert_eq!(preview.profile_requested, "pades-b-t");
    assert_eq!(
        preview.profile_verified, "unknown",
        "never asserted without conformance"
    );
    assert_eq!(preview.entitlement, "unknown");
    assert_eq!(preview.tsa_endpoint_host, "tsa.example.test");
    assert!(!preview.endpoint_is_loopback);
    assert!(plan.is_none(), "no output — no executable plan");
    // Source hash matches an independent computation.
    assert_eq!(
        preview.input_sha256,
        signet::timestamp_preview::sha256_hex(b"%PDF-1.4 fixture bytes")
    );
    let after: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(before, after, "preview created no persistent output");
    std::fs::remove_dir_all(&dir).ok();
}

/// With an output the plan is executable-shaped and survives canonical
/// plan validation — including sorted effects/parameters and network
/// policy consistency.
#[test]
fn output_yields_valid_executable_plan() {
    let dir = unique_dir("without");
    let input = dir.join("doc.pdf");
    std::fs::write(&input, b"content").unwrap();
    let (preview, plan) = preview_timestamp(
        &input,
        Some("out.pdf"),
        "pades-b-lt",
        ENDPOINT,
        2_000_000_000,
    )
    .expect("preview");
    assert!(preview.executable);
    let plan = plan.expect("plan exists with output");
    plan.validate().expect("canonical validation passes");
    assert_eq!(plan.operation, "timestamp");
    assert_eq!(plan.policy_network, "online");
    assert!(
        plan.expected_side_effects
            .iter()
            .any(|e| e == "network-access")
    );
    assert!(
        !plan.expected_side_effects.iter().any(|e| e == "token-use"),
        "timestamp evidence packaging does not use the token"
    );
    // The plan carries no TSA secret and no credential — only the host.
    let serialized = serde_json::to_string(&plan).unwrap();
    assert!(!serialized.contains("password") && !serialized.contains('@'));
    // Certificate binding is honestly unbound offline, never a misuse of
    // the input hash.
    assert!(plan.certificate_sha256.bytes().all(|b| b == b'0'));
    std::fs::remove_dir_all(&dir).ok();
}

/// Endpoint discipline: plaintext http never acceptable, credentials in
/// URLs rejected distinctly, loopback destinations flagged honestly.
#[test]
fn endpoint_validation_matrix() {
    let dir = unique_dir("matrix");
    let input = dir.join("d.bin");
    std::fs::write(&input, b"x").unwrap();
    assert_eq!(
        preview_timestamp(&input, None, "basic", "http://tsa.example.test/", 1)
            .err()
            .map(|e| e.reason()),
        Some("invalid-tsa-endpoint"),
        "cleartext http is never a timestamp destination"
    );
    assert_eq!(
        preview_timestamp(
            &input,
            None,
            "basic",
            "https://user:pw@tsa.example.test/",
            1
        )
        .err()
        .map(|e| e.reason()),
        Some("credential-in-endpoint")
    );
    let (loopback_preview, _) =
        preview_timestamp(&input, None, "basic", "https://127.0.0.1:8080/tsa", 1).unwrap();
    assert!(loopback_preview.endpoint_is_loopback);
    assert_eq!(loopback_preview.tsa_endpoint_host, "127.0.0.1");
    std::fs::remove_dir_all(&dir).ok();
}

/// Unknown profiles reject rather than approximating; malformed input
/// rejects unreadable. Structural evidence: the module source contains
/// no network or token imports — verify by reading it back.
#[test]
fn unknown_profile_and_side_effect_structure() {
    let dir = unique_dir("prof");
    let input = dir.join("d.bin");
    std::fs::write(&input, b"x").unwrap();
    assert_eq!(
        preview_timestamp(&input, None, "pades-ish", ENDPOINT, 1)
            .err()
            .map(|e| e.reason()),
        Some("unknown-profile")
    );
    assert_eq!(
        preview_timestamp(&dir.join("missing.bin"), None, "basic", ENDPOINT, 1)
            .err()
            .map(|e| e.reason()),
        Some("input-unreadable")
    );
    // Structural side-effect proof: the service module cannot reach the
    // network or token — no such imports exist in its source.
    let source = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/timestamp_preview.rs"
    ))
    .unwrap();
    for banned in [
        "reqwest",
        "WinHttp",
        "wininet",
        "TcpStream",
        "crypt_sign",
        "ncrypt",
    ] {
        assert!(
            !source.contains(banned),
            "module must not reference {banned}"
        );
    }
    let _ = TimestampPreviewError::InvalidEndpoint;
    let _plan_type_check: Option<CanonicalPlan> = None;
    std::fs::remove_dir_all(&dir).ok();
}
