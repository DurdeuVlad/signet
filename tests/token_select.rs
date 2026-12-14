//! Acceptance evidence for token/certificate selection (08.02): selection
//! binds token identity and certificate fingerprint; duplicate fingerprints,
//! missing or ambiguous key associations fail rather than choosing first;
//! no process-local handle persists (K01/K02).

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn der(seed: u8) -> String {
    // Distinct synthetic DER-like blobs; only the fingerprint matters.
    hex::encode([0x30, 0x82, seed, seed.wrapping_add(1), 0x05, 0x00])
}

mod hex {
    pub fn encode(bytes: [u8; 6]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}

fn fingerprint(der_hex: &str) -> String {
    let bytes: Vec<u8> = (0..der_hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&der_hex[index..index + 2], 16).unwrap())
        .collect();
    format!("{:x}", Sha256::digest(&bytes))
}

fn cert(der_hex: &str, key_id: Option<&str>) -> Value {
    json!({
        "type": "x509-signing",
        "der_hex": der_hex,
        "issuer": "Synthetic CA",
        "not_before": "2026-01-01T00:00:00Z",
        "not_after": "2027-01-01T00:00:00Z",
        "key_usage": ["digital-signature"],
        "extended_usage": [],
        "key_id": key_id,
    })
}

fn token(label: &str, serial: &str, certs: Vec<Value>, key_ids: Vec<&str>) -> Value {
    json!({
        "label": label,
        "manufacturer": "Synthetic Manufacturer",
        "model": "Synthetic Model",
        "serial": serial,
        "certificate_access": "public",
        "certificates": certs,
        "key_ids": key_ids,
    })
}

fn write_fixture(label: &str, tokens: Vec<Value>) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("signet-tselect-{label}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("tokens.json");
    std::fs::write(
        &path,
        json!({"schema_version": "1.0", "tokens": tokens}).to_string(),
    )
    .unwrap();
    path
}

fn selector_of(label: &str, serial: &str) -> String {
    // Mirror digest_parts: sha256 of the JSON string array.
    let parts = json!([label, "Synthetic Manufacturer", "Synthetic Model", serial]);
    format!("{:x}", Sha256::digest(parts.to_string().as_bytes()))
}

fn cli(args: &[&str]) -> (Value, i32) {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(args)
        .output()
        .unwrap();
    let code = output.status.code().unwrap_or(-1);
    (serde_json::from_slice(&output.stdout).unwrap(), code)
}

#[test]
fn unique_selection_binds_token_identity_and_fingerprint() {
    let der = der(1);
    let fp = fingerprint(&der);
    let fixture = write_fixture(
        "unique",
        vec![token(
            "TokenA",
            "sn-1",
            vec![cert(&der, Some("key-1"))],
            vec!["key-1"],
        )],
    );
    let (env, code) = cli(&[
        "token",
        "select",
        "--json",
        "--fixture",
        fixture.to_str().unwrap(),
        "--certificate",
        &fp,
    ]);
    assert_eq!(code, 0, "{env}");
    assert_eq!(env["status"], "success");
    let data = &env["data"];
    assert_eq!(data["selection_state"], "unique");
    assert_eq!(data["certificate_fingerprint"], fp);
    assert_eq!(data["token_selector"], selector_of("TokenA", "sn-1"));
    assert_eq!(data["key_capability"], "present");
    assert_eq!(data["login_used"], false);
    assert_eq!(data["object_handle_persisted"], false);
    assert_eq!(data["private_key_exported"], false);
}

#[test]
fn duplicate_fingerprints_are_ambiguous_until_selector_narrows() {
    let der = der(2);
    let fp = fingerprint(&der);
    // Same certificate on two tokens (K02).
    let fixture = write_fixture(
        "dup",
        vec![
            token(
                "TokenA",
                "sn-1",
                vec![cert(&der, Some("key-1"))],
                vec!["key-1"],
            ),
            token(
                "TokenB",
                "sn-2",
                vec![cert(&der, Some("key-1"))],
                vec!["key-1"],
            ),
        ],
    );
    let base = [
        "token",
        "select",
        "--json",
        "--fixture",
        fixture.to_str().unwrap(),
        "--certificate",
        &fp,
    ];
    let (env, _) = cli(&base);
    assert_ne!(
        env["status"], "success",
        "duplicate must be ambiguous: {env}"
    );
    assert_eq!(env["error"]["code"], "certificate-ambiguous");
    // Selector narrows to exactly one — selection succeeds with binding.
    let selector_b = selector_of("TokenB", "sn-2");
    let mut args: Vec<&str> = base.to_vec();
    args.extend(["--token", &selector_b]);
    let (env, code) = cli(&args);
    assert_eq!(code, 0, "{env}");
    assert_eq!(env["data"]["token_selector"], selector_of("TokenB", "sn-2"));
    // Unknown selector is rejected distinctly.
    let mut args: Vec<&str> = base.to_vec();
    let bogus = "ff".repeat(32);
    args.extend(["--token", &bogus]);
    let (env, _) = cli(&args);
    assert_eq!(env["error"]["code"], "token-selector-unknown");
}

#[test]
fn missing_or_ambiguous_key_associations_fail() {
    let der = der(3);
    let fp = fingerprint(&der);
    for (label, certificate, key_ids, case) in [
        // key_id references no key on the token
        (
            "absent",
            cert(&der, Some("key-x")),
            vec!["key-y"],
            "absent key",
        ),
        // key id duplicated on the token — ambiguous association
        (
            "dupkey",
            cert(&der, Some("key-1")),
            vec!["key-1", "key-1"],
            "duplicate key id",
        ),
    ] {
        let fixture = write_fixture(
            label,
            vec![token("TokenA", "sn-1", vec![certificate], key_ids)],
        );
        let (env, _) = cli(&[
            "token",
            "select",
            "--json",
            "--fixture",
            fixture.to_str().unwrap(),
            "--certificate",
            &fp,
        ]);
        assert_eq!(
            env["error"]["code"], "key-association-ambiguous-or-missing",
            "{case}: {env}"
        );
        assert_ne!(env["status"], "success");
    }
    // Certificate carrying no key id at all.
    let fixture = write_fixture(
        "nokeyid",
        vec![token(
            "TokenA",
            "sn-1",
            vec![cert(&der, None)],
            vec!["key-1"],
        )],
    );
    let (env, _) = cli(&[
        "token",
        "select",
        "--json",
        "--fixture",
        fixture.to_str().unwrap(),
        "--certificate",
        &fp,
    ]);
    assert_eq!(
        env["error"]["code"], "key-association-ambiguous-or-missing",
        "missing key id: {env}"
    );
}

#[test]
fn not_found_and_invalid_criteria_are_distinct() {
    let der = der(4);
    let fp = fingerprint(&der);
    let other = "00".repeat(32);
    let fixture = write_fixture(
        "nf",
        vec![token(
            "TokenA",
            "sn-1",
            vec![cert(&der, Some("key-1"))],
            vec!["key-1"],
        )],
    );
    let (env, _) = cli(&[
        "token",
        "select",
        "--json",
        "--fixture",
        fixture.to_str().unwrap(),
        "--certificate",
        &other,
    ]);
    assert_eq!(env["error"]["code"], "certificate-not-found");
    // Malformed fingerprint rejected before fixture access.
    let (env, _) = cli(&[
        "token",
        "select",
        "--json",
        "--fixture",
        "Z:\\nonexistent\\tokens.json",
        "--certificate",
        "zz",
    ]);
    assert_eq!(env["error"]["code"], "invalid-selection-criteria");
    // Missing fixture is a boundary-class failure, not a selection outcome.
    let (env, _) = cli(&[
        "token",
        "select",
        "--json",
        "--fixture",
        "Z:\\nonexistent\\tokens.json",
        "--certificate",
        &fp,
    ]);
    assert_ne!(env["status"], "success", "{env}");
    assert_ne!(env["error"]["code"], "certificate-not-found", "{env}");
}
