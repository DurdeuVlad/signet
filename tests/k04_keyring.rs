//! K04 acceptance evidence: the legacy python-keyring WinVault backend's
//! target, encoding and compound-fallback behavior, proven through real
//! Windows Credential Manager operations over randomly named throwaway
//! entries only. No pre-existing credential is ever read or touched.

#![cfg(windows)]

use signet::cred_migrate::probe_keyring_target_semantics;

/// The backend's first resolution step: a credential written under the
/// bare service target is found by reading that exact target.
#[test]
fn service_target_resolution_holds() {
    let report = probe_keyring_target_semantics().expect("probe runs");
    assert!(
        report.service_target_resolves,
        "service target must resolve: {report:?}"
    );
}

/// The fallback step exists and is needed: an entry living only under
/// the compound username@service target is invisible to the bare service
/// read yet resolvable through the compound read — exactly the resolution
/// ordering the keyring backend performs for moved entries.
#[test]
fn compound_fallback_is_needed_and_works() {
    let report = probe_keyring_target_semantics().expect("probe runs");
    assert!(
        report.compound_fallback_needed_and_works,
        "compound fallback must be needed and working: {report:?}"
    );
}

/// The UserName field round-trips exactly — the backend's user-matching
/// check depends on it — and the UTF-16LE blob encoding keyring writes
/// survives byte-exactly.
#[test]
fn username_field_and_utf16_encoding_roundtrip() {
    let report = probe_keyring_target_semantics().expect("probe runs");
    assert!(report.username_field_exact, "username exact: {report:?}");
    assert!(report.utf16_blob_exact, "utf16 exact: {report:?}");
}

/// Structural honesty: the probe never reads pre-existing entries and
/// removes everything it creates.
#[test]
fn probe_is_synthetic_only_and_cleans_up() {
    let report = probe_keyring_target_semantics().expect("probe runs");
    assert!(!report.preexisting_entries_read);
    assert!(report.synthetic_entries_removed);
}
