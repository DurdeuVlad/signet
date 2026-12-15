#![cfg(windows)]

//! CLI acceptance evidence for `cert inspect` (issue #67 slice A):
//! exact slice-08 metadata contract over synthetic fixtures — public
//! metadata only, never a login, never a write, exact-match selection
//! with cross-token duplicates ambiguous per the selection discipline.

use serde_json::{Value, json};
use sha2::Digest as _;
use sha2::Sha256;

fn der(seed: u8) -> String {
    [seed; 6].iter().map(|b| format!("{b:02x}")).collect()
}

fn fingerprint(der_hex: &str) -> String {
    let bytes: Vec<u8> = (0..der_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&der_hex[i..i + 2], 16).unwrap())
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

fn write_fixture(tag: &str, tokens: Vec<Value>) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("signet-certinsp-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("tokens.json");
    std::fs::write(
        &path,
        json!({"schema_version": "1.0", "tokens": tokens}).to_string(),
    )
    .unwrap();
    path
}

fn cli(args: &[String]) -> (Value, i32) {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(args)
        .output()
        .unwrap();
    let code = output.status.code().unwrap_or(-1);
    (
        serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
            panic!("stdout parses: {}", String::from_utf8_lossy(&output.stdout))
        }),
        code,
    )
}

fn inspect_args(fixture: &std::path::Path, extra: &[&str]) -> Vec<String> {
    let mut args: Vec<String> = vec![
        "cert".into(),
        "inspect".into(),
        "--fixture".into(),
        fixture.to_string_lossy().to_string(),
        "--json".into(),
    ];
    args.extend(extra.iter().map(|s| s.to_string()));
    args
}

#[test]
fn inspection_reports_exact_slice08_metadata_contract() {
    let key_der = der(7);
    let no_key_der = der(9);
    let fixture = write_fixture(
        "contract",
        vec![token(
            "TokenA",
            "1111",
            vec![cert(&key_der, Some("k1")), cert(&no_key_der, Some("k2"))],
            vec!["k1"],
        )],
    );
    let (envelope, code) = cli(&inspect_args(&fixture, &[]));
    assert_eq!(code, 0);
    assert_eq!(envelope["operation"], "cert-inspect");
    assert_eq!(envelope["status"], "success");
    let data = &envelope["data"];
    assert_eq!(data["token_count"], 1);
    assert_eq!(data["certificate_count"], 2);
    assert_eq!(data["login_used"], false, "public inspection never logs in");
    let certs = data["certificates"].as_array().unwrap();
    assert_eq!(certs.len(), 2);
    let with_key = certs
        .iter()
        .find(|c| c["fingerprint"] == fingerprint(&key_der))
        .expect("keyed certificate listed");
    assert_eq!(with_key["certificate_type"], "x509-signing");
    assert_eq!(with_key["issuer"], "Synthetic CA");
    assert_eq!(with_key["not_before"], "2026-01-01T00:00:00Z");
    assert_eq!(with_key["not_after"], "2027-01-01T00:00:00Z");
    assert_eq!(with_key["key_capability"], "present");
    let without_key = certs
        .iter()
        .find(|c| c["fingerprint"] == fingerprint(&no_key_der))
        .expect("unkeyed certificate listed");
    assert_eq!(without_key["key_capability"], "absent");
    assert!(
        !envelope.to_string().contains("1111"),
        "token serial never in output"
    );
}

#[test]
fn fingerprint_filter_selects_exactly_one() {
    let target = der(3);
    let fixture = write_fixture(
        "filter",
        vec![token(
            "TokenA",
            "2222",
            vec![cert(&target, None), cert(&der(4), None)],
            vec![],
        )],
    );
    let fp = fingerprint(&target);
    let (envelope, code) = cli(&inspect_args(&fixture, &["--fingerprint", &fp]));
    assert_eq!(code, 0);
    let certs = envelope["data"]["certificates"].as_array().unwrap();
    assert_eq!(certs.len(), 1);
    assert_eq!(certs[0]["fingerprint"], fp);
}

#[test]
fn cross_token_duplicate_fingerprint_is_ambiguous_never_first_wins() {
    let shared = der(5);
    let fixture = write_fixture(
        "dup",
        vec![
            token("TokenA", "3333", vec![cert(&shared, None)], vec![]),
            token("TokenB", "4444", vec![cert(&shared, None)], vec![]),
        ],
    );
    let fp = fingerprint(&shared);
    let (envelope, code) = cli(&inspect_args(&fixture, &["--fingerprint", &fp]));
    assert_ne!(code, 0, "duplicate fingerprints reject");
    assert_eq!(envelope["error"]["code"], "cert-inspect-ambiguous");
}

#[test]
fn missing_fingerprint_and_invalid_input_fail_exactly() {
    let fixture = write_fixture(
        "missing",
        vec![token("TokenA", "5555", vec![cert(&der(6), None)], vec![])],
    );
    let absent = "ab".repeat(32);
    let (envelope, code) = cli(&inspect_args(&fixture, &["--fingerprint", &absent]));
    assert_ne!(code, 0);
    assert_eq!(envelope["error"]["code"], "cert-inspect-not-found");
    let (envelope2, code2) = cli(&inspect_args(&fixture, &["--fingerprint", "not-hex"]));
    assert_ne!(code2, 0);
    assert_eq!(envelope2["error"]["code"], "cert-inspect-invalid-criteria");
    let missing_file = fixture.parent().unwrap().join("gone.json");
    let (envelope3, code3) = cli(&inspect_args(&missing_file, &[]));
    assert_ne!(code3, 0);
    assert_eq!(envelope3["error"]["code"], "cert-inspect-discovery-failed");
}

#[test]
fn inspection_is_read_only_and_writes_nothing() {
    let fixture = write_fixture(
        "readonly",
        vec![token("TokenA", "6666", vec![cert(&der(8), None)], vec![])],
    );
    let dir = fixture.parent().unwrap().to_path_buf();
    let before: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            (e.file_name(), e.metadata().unwrap().len())
        })
        .collect();
    let fixture_before = std::fs::read(&fixture).unwrap();
    let (_, code) = cli(&inspect_args(&fixture, &[]));
    assert_eq!(code, 0);
    let after: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            (e.file_name(), e.metadata().unwrap().len())
        })
        .collect();
    assert_eq!(before, after, "no files created or modified");
    assert_eq!(
        std::fs::read(&fixture).unwrap(),
        fixture_before,
        "fixture bytes untouched"
    );
}

#[test]
fn no_fixture_reports_live_discovery_unsupported_honestly() {
    let (envelope, code) = cli(&["cert".into(), "inspect".into(), "--json".into()]);
    assert_ne!(code, 0);
    assert_eq!(
        envelope["error"]["code"],
        "live-token-discovery-unsupported"
    );
}
