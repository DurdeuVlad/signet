//! Acceptance evidence for certificate expiry / renewal-eligibility
//! preview (slice 09.01, cases R01/R02/R03): accurate UTC expiry before
//! and after the date, stale/unavailable rules yield unknown
//! eligibility, zero network/browser/token side effects.

#![cfg(windows)]

use signet::cms_sign::SyntheticSigner;
use signet::renewal_preview::{ProviderRules, preview_renewal};
use windows_sys::Win32::Foundation::SYSTEMTIME;

fn system_time(year: u16, month: u16, day: u16) -> SYSTEMTIME {
    SYSTEMTIME {
        wYear: year,
        wMonth: month,
        wDayOfWeek: 0,
        wDay: day,
        wHour: 0,
        wMinute: 0,
        wSecond: 0,
        wMilliseconds: 0,
    }
}

const EXPIRY_2030_06_15: i64 = 1_907_712_000;
const WITHIN_WINDOW: i64 = 1_907_280_000; // 2030-06-10, five days before expiry
const AFTER_EXPIRY: i64 = 1_909_094_400; // 2030-07-01
const WELL_BEFORE: i64 = 1_893_456_000; // 2030-01-01

fn expiring_certificate() -> Vec<u8> {
    SyntheticSigner::generate_expiring_at(system_time(2030, 6, 15))
        .expect("generates")
        .certificate_der()
        .expect("der")
}

/// R01: accurate UTC expiry calculation before, within and beyond the
/// policy window — same certificate, three capture instants.
#[test]
fn utc_expiry_correct_across_window_positions() {
    let der = expiring_certificate();

    let before = preview_renewal(&der, None, WELL_BEFORE).expect("previews");
    assert_eq!(
        before.not_after_epoch, EXPIRY_2030_06_15,
        "exact UTC expiry extracted"
    );
    assert_eq!(before.expiry_state, "valid-beyond-window");
    assert!(before.days_remaining > 30);

    let within = preview_renewal(&der, None, WITHIN_WINDOW).expect("previews");
    assert_eq!(within.expiry_state, "expiring-within-window");
    assert_eq!(within.days_remaining, 5, "signed day arithmetic exact");

    let after = preview_renewal(&der, None, AFTER_EXPIRY).expect("previews");
    assert_eq!(after.expiry_state, "expired");
    assert!(after.days_remaining < 0, "negative days after the date");
    assert_eq!(
        after.not_after_epoch, before.not_after_epoch,
        "same cert same expiry"
    );
}

/// R02: stale or unavailable provider rules produce unknown eligibility
/// — and even current rules cannot assert eligibility offline, because
/// entitlement and identity data are genuinely unestablished. The
/// freshness indicator itself must be accurate.
#[test]
fn rules_freshness_and_unknown_eligibility() {
    let der = expiring_certificate();
    let now = WITHIN_WINDOW;

    let unavailable = preview_renewal(&der, None, now).expect("previews");
    assert_eq!(unavailable.provider_rules, "unavailable");
    assert_eq!(unavailable.eligibility, "unknown");
    assert_eq!(unavailable.eligibility_basis, "provider-rules-unavailable");

    let fresh = preview_renewal(
        &der,
        Some(ProviderRules {
            retrieved_at_epoch: (now - 5 * 86_400) as u64,
        }),
        now,
    )
    .expect("previews");
    assert_eq!(fresh.provider_rules, "current");
    assert_eq!(fresh.eligibility, "unknown");
    assert_eq!(
        fresh.eligibility_basis, "entitlement-and-identity-not-established-offline",
        "fresh rules never fabricate entitlement"
    );

    let stale = preview_renewal(
        &der,
        Some(ProviderRules {
            retrieved_at_epoch: (now - 90 * 86_400) as u64,
        }),
        now,
    )
    .expect("previews");
    assert_eq!(stale.provider_rules, "stale");
    assert_eq!(stale.eligibility, "unknown");
    assert_eq!(stale.eligibility_basis, "provider-rules-stale");
}

/// R03: the preview performs no network, browser, token or persistent
/// side effects — asserted in the report and proven structurally by the
/// module's own source.
#[test]
fn offline_preview_has_no_side_effects() {
    let der = expiring_certificate();
    let report = preview_renewal(&der, None, WITHIN_WINDOW).expect("previews");
    assert!(!report.preview_network_access);
    assert!(!report.preview_browser_opened);
    assert!(!report.preview_token_session);
    assert!(!report.preview_persistent_write);
    assert_eq!(
        report.renewal_status, "not_started",
        "preview never advances renewal"
    );
    let source = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/renewal_preview.rs"
    ))
    .unwrap();
    for banned in [
        "TcpStream",
        "reqwest",
        "WinHttp",
        "ShellExecute",
        "ncrypt",
        "std::fs::write",
    ] {
        assert!(
            !source.contains(banned),
            "module must not reference {banned}"
        );
    }
}

/// Malformed certificates reject closed rather than guessing dates.
#[test]
fn malformed_certificate_rejects() {
    assert_eq!(
        preview_renewal(b"not a certificate", None, 0)
            .err()
            .map(|e| e.reason()),
        Some("certificate-malformed")
    );
    assert_eq!(
        preview_renewal(&[], None, 0).err().map(|e| e.reason()),
        Some("certificate-malformed")
    );
}
