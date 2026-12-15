//! R01/R02/R03 acceptance evidence: renewal preview computes UTC expiry
//! correctly before and after the date, stale or unavailable provider rules
//! yield eligibility unknown, and the preview opens no network, browser or
//! token session.

use signet::renewal_preview::{ProviderRules, preview_renewal};
use std::process::Command;

fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest as _;
    format!("{:x}", sha2::Sha256::digest(data))
}

fn signer_der() -> Vec<u8> {
    signet::cms_sign::SyntheticSigner::generate_persistent()
        .unwrap()
        .certificate_der()
        .unwrap()
}

#[test]
fn utc_expiry_correct_before_and_after_date() {
    let der = signer_der();
    let view_before = preview_renewal(&der, 1_700_000_000, &ProviderRules::Unavailable).unwrap();
    assert!(!view_before.expired);
    assert_eq!(
        view_before.seconds_remaining,
        view_before.not_after_epoch - 1_700_000_000
    );
    assert!(view_before.seconds_remaining > 0);
    let far_future = 4_000_000_000;
    let view_after = preview_renewal(&der, far_future, &ProviderRules::Unavailable).unwrap();
    assert!(view_after.expired);
    assert!(view_after.seconds_remaining < 0);
    let at_boundary = preview_renewal(
        &der,
        view_before.not_after_epoch,
        &ProviderRules::Unavailable,
    )
    .unwrap();
    assert!(at_boundary.expired);
}

#[test]
fn stale_or_unavailable_rules_yield_eligibility_unknown() {
    let der = signer_der();
    let now = 1_700_000_000;
    let unavailable = preview_renewal(&der, now, &ProviderRules::Unavailable).unwrap();
    assert_eq!(unavailable.eligibility, "unknown");
    assert_eq!(unavailable.provider_rules, "unavailable");
    assert!(unavailable.stale_information);
    let fresh = preview_renewal(
        &der,
        now,
        &ProviderRules::Retrieved {
            retrieval_epoch: now - 60,
        },
    )
    .unwrap();
    assert_eq!(fresh.eligibility, "unknown");
    assert!(!fresh.stale_information);
    let stale = preview_renewal(
        &der,
        now,
        &ProviderRules::Retrieved {
            retrieval_epoch: now - 40 * 24 * 60 * 60,
        },
    )
    .unwrap();
    assert_eq!(stale.eligibility, "unknown");
    assert_eq!(stale.provider_rules, "stale");
    assert!(stale.stale_information);
}

#[test]
fn preview_opens_no_network_browser_or_token() {
    let der = signer_der();
    let preview = preview_renewal(&der, 1_700_000_000, &ProviderRules::Unavailable).unwrap();
    assert!(!preview.network_access);
    assert!(!preview.token_access);
    assert!(!preview.browser_opened);
    assert!(preview.renewal_not_requested);
}

#[test]
fn cli_preview_reports_expiry_and_never_implies_renewal() {
    let dir = std::env::temp_dir().join(format!("signet-renewal-{}", std::process::id()));
    let _ = std::fs::create_dir(&dir);
    let cert_path = dir.join("cert.der");
    std::fs::write(&cert_path, signer_der()).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_signet"))
        .args([
            "renewal",
            "preview",
            "--certificate",
            &cert_path.to_string_lossy(),
            "--json",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let envelope: serde_json::Value =
        serde_json::from_str(&stdout).unwrap_or_else(|_| panic!("envelope parse: {stdout}"));
    assert_eq!(envelope["operation"], "renewal-preview");
    assert!(envelope["data"]["not_after_epoch"].is_number());
    assert_eq!(envelope["data"]["eligibility"], "unknown");
    assert_eq!(envelope["data"]["network_access"], false);
    assert_eq!(envelope["data"]["token_access"], false);
    assert_eq!(
        envelope["data"]["certificate_sha256"],
        sha256_hex(&signer_der())
    );
    let _ = std::fs::remove_dir_all(&dir);
}
