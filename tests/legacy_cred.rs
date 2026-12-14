#![cfg(windows)]

//! Acceptance evidence for legacy credential compatibility (issue
//! #65, K04): synthetic Windows credential create/read/delete and
//! python-keyring field-shape compatibility using throwaway entries
//! only — the real legacy PIN is structurally unreadable because
//! every operation refuses targets outside the synthetic prefix.
//! K08 (disposable live-token signature verification) requires a
//! physical SafeNet token and is honestly environment-unsupported
//! in this harness; recorded as such rather than assumed.

use signet::legacy_cred::{
    CredError, SYNTHETIC_PREFIX, delete_synthetic, read_synthetic, write_synthetic,
};

fn target(tag: &str) -> String {
    format!(
        "{SYNTHETIC_PREFIX}{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )
}

#[test]
fn synthetic_credential_roundtrips_byte_exact_and_deletes() {
    let target = target("roundtrip");
    let secret = "synthetic-secret-not-a-pin".as_bytes();
    write_synthetic(&target, "synthetic-user", secret).expect("synthetic write succeeds");
    let read = read_synthetic(&target).expect("read-back succeeds");
    assert_eq!(
        read, secret,
        "the credential blob round-trips byte-exact through the real store"
    );
    delete_synthetic(&target).expect("delete succeeds");
    let gone = read_synthetic(&target);
    assert_eq!(
        gone.err(),
        Some(CredError::ReadFailed),
        "the entry is absent after deletion — cleanup is real"
    );
}

#[test]
fn real_legacy_targets_are_structurally_untouchable() {
    // The non-goal protection is the lane's core acceptance bar:
    // targets outside the synthetic prefix refuse in EVERY direction
    // before any platform call — reading the real legacy PIN is not
    // merely untested, it is structurally impossible.
    for real_target in [
        "SafeNet Token",
        "eToken",
        "signet-vault",
        "legacy-pin-store",
    ] {
        assert!(!real_target.starts_with(SYNTHETIC_PREFIX));
        assert_eq!(
            read_synthetic(real_target).err(),
            Some(CredError::NonSyntheticTarget),
            "reads of real targets refuse"
        );
        assert_eq!(
            write_synthetic(real_target, "u", b"x").err(),
            Some(CredError::NonSyntheticTarget),
            "writes to real targets refuse — no clobbering"
        );
        assert_eq!(
            delete_synthetic(real_target).err(),
            Some(CredError::NonSyntheticTarget),
            "deletes of real targets refuse — no silent deletion"
        );
    }
}

#[test]
fn keyring_field_shape_roundtrips_utf16_and_utf8_payloads() {
    // python-keyring's WinVault backend stores service-as-target,
    // username as a discrete attribute, and the secret as the blob.
    // Both UTF-8 (modern keyring) and UTF-16LE (legacy pywin32
    // wide-string) payloads must survive byte-exact — encoding
    // behavior is what K04 requires established.
    let target = target("encoding");
    let utf8_payload = "secret-ș-comma-below".as_bytes().to_vec();
    write_synthetic(&target, "synthetic-user", &utf8_payload).unwrap();
    assert_eq!(
        read_synthetic(&target).unwrap(),
        utf8_payload,
        "utf-8 payloads round-trip byte-exact"
    );
    let utf16le: Vec<u8> = "wide-payload-ț"
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    write_synthetic(&target, "synthetic-user", &utf16le).unwrap();
    assert_eq!(
        read_synthetic(&target).unwrap(),
        utf16le,
        "utf-16le payloads round-trip byte-exact — overwrite replaces cleanly"
    );
    delete_synthetic(&target).unwrap();
}

#[test]
fn oversized_and_missing_targets_fail_distinctly() {
    let long = format!("{SYNTHETIC_PREFIX}{}", "x".repeat(300));
    assert_eq!(
        write_synthetic(&long, "u", b"x").err(),
        Some(CredError::TargetTooLong),
        "oversized targets refuse distinctly"
    );
    let absent = target("never-written");
    assert_eq!(
        read_synthetic(&absent).err(),
        Some(CredError::ReadFailed),
        "absent entries report read failure rather than fabricating bytes"
    );
    assert_eq!(
        delete_synthetic(&absent).err(),
        Some(CredError::DeleteFailed),
        "deleting the absent reports failure rather than silent success"
    );
}
