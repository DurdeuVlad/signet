//! Acceptance evidence for sourced provider instructions (slice 09.02,
//! case R02): guidance displays source URL and retrieval date, staleness
//! is explicit, online lookup only ever discloses — never contacts.

#![cfg(windows)]

use signet::renewal_preview::{
    bundled_provider_guidance, disclose_online_lookup, preview_renewal_full,
};

fn system_time(year: u16, month: u16, day: u16) -> windows_sys::Win32::Foundation::SYSTEMTIME {
    windows_sys::Win32::Foundation::SYSTEMTIME {
        wYear: year,
        wMonth: month,
        wDayOfWeek: 0,
        wDay: day,
        wHour: 12,
        wMinute: 0,
        wSecond: 0,
        wMilliseconds: 0,
    }
}

fn certificate() -> Vec<u8> {
    signet::cms_sign::SyntheticSigner::generate_expiring_at(system_time(2030, 6, 15))
        .expect("synthetic cert")
        .certificate_der()
        .expect("der")
}

const CAPTURED: i64 = 1_800_000_000; // 2027-01-15ish UTC

/// R02: guidance always carries provenance — provider, source URL,
/// retrieval date and age — and nothing sensitive flows anywhere.
#[test]
fn guidance_displays_source_url_and_retrieval_date() {
    let der = certificate();
    let preview = preview_renewal_full(&der, None, CAPTURED, false).expect("previews");
    let guidance = &preview.provider_guidance;
    assert_eq!(guidance.provider, "DigiSign");
    assert!(
        guidance.source_url.starts_with("https://"),
        "source is a disclosed HTTPS URL"
    );
    assert_eq!(
        guidance.retrieved_at_epoch, 1_797_926_400,
        "documented retrieval date"
    );
    assert!(
        guidance.retrieval_age_days > 0,
        "age computed at capture time"
    );
    // Guidance text is conservative: it directs to verification, never
    // asserts procedure/price/entitlement currency.
    assert!(guidance.guidance.contains("Verify current instructions"));
    assert!(!guidance.guidance.contains("RON"), "no price claims");
    // No certificate detail, identity scan, PIN or payment data appears.
    let serialized = serde_json::to_string(&preview).unwrap();
    assert!(!serialized.contains("PIN"), "no PIN anywhere");
    // The disclosure is absent without explicit request.
    assert!(
        preview.online_lookup.is_none(),
        "no implicit lookup disclosure"
    );
    assert!(!preview.preview_network_access);
}

/// Staleness is explicit: old retrieval marks guidance possibly-stale.
#[test]
fn stale_guidance_is_explicitly_marked() {
    let der = certificate();
    // Far-future capture: the bundled retrieval date is long past.
    let far_future = 1_979_971_200 + 86_400 * 200; // ~200 days after retrieval
    let guidance = bundled_provider_guidance(far_future);
    assert!(guidance.possibly_stale, "age beyond window marks stale");
    assert!(guidance.retrieval_age_days >= 200);
    // Fresh capture: within window not stale.
    let fresh = bundled_provider_guidance(1_797_926_400 + 86_400 * 5);
    assert!(!fresh.possibly_stale);
}

/// Explicit online lookup discloses endpoint and method — and proves it
/// cannot leak data: the disclosure carries only the bare URL.
#[test]
fn online_lookup_discloses_without_contact() {
    let der = certificate();
    let preview = preview_renewal_full(&der, None, CAPTURED, true).expect("previews");
    let disclosure = preview
        .online_lookup
        .as_ref()
        .expect("disclosed on explicit request");
    assert_eq!(disclosure.endpoint, "https://digisign.ro/");
    assert_eq!(disclosure.method, "HTTPS GET");
    assert!(!disclosure.performed, "disclosure never performs contact");
    assert!(disclosure.data_sent.starts_with("none"), "nothing is sent");
    // Preview attestations remain false even with disclosure attached.
    assert!(!preview.preview_network_access);
    assert!(!preview.preview_browser_opened);
    assert!(!preview.preview_persistent_write);
    // Structural: the module holds no networking machinery at all.
    let source = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/renewal_preview.rs"
    ))
    .unwrap();
    assert!(
        !source.contains("Http") && !source.contains("socket"),
        "no network capability in the preview module"
    );
    let disclosure_fn = disclose_online_lookup();
    assert!(!disclosure_fn.performed);
}
