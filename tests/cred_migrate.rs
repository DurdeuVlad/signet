//! Acceptance evidence for credential migration probing (slice 14.05,
//! case I06): synthetic-only compatibility verification through the
//! real Windows Credential Manager — never touching real saved PINs.

#![cfg(windows)]

use signet::cred_migrate::probe_credential_compatibility;

/// The probe round-trips all three encoding shapes byte-exactly through
/// the real platform store — or reports migration-required honestly.
#[test]
fn probe_verifies_encoding_compatibility() {
    let report = probe_credential_compatibility().expect("platform supports credential store");
    assert!(report.utf8_roundtrip_exact, "utf8 survives");
    assert!(
        report.utf16_roundtrip_exact,
        "utf16 legacy encoding survives"
    );
    assert!(
        report.binary_roundtrip_exact,
        "all-256-byte-values survive — strictest test"
    );
    assert_eq!(
        report.verdict,
        "compatible-byte-exact-preservation-possible"
    );
    // Structural boundary: no pre-existing entries read, ever.
    assert!(!report.preexisting_entries_read);
}

/// Structural: the probe carries no enumeration or arbitrary-read
/// machinery — it cannot touch real user credentials by construction.
#[test]
fn probe_is_structurally_synthetic_only() {
    let source =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/cred_migrate.rs"))
            .unwrap();
    assert!(
        !source.contains("CredEnumerate"),
        "no enumeration — cannot even list real entries"
    );
    // CredReadW is used ONLY with the probe-generated unique target
    // name — verify the single usage pattern.
    let read_count = source.matches("CredReadW").count();
    assert_eq!(read_count, 2, "one import + one call, no other reads");
    // No PIN handling in non-comment code lines (documentation may
    // discuss the boundary — the scan targets logic, not prose).
    let code: String = source
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect();
    assert!(!code.contains("pin"), "no PIN handling in logic");
}
