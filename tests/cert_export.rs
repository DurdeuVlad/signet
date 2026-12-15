#![cfg(windows)]

//! CLI acceptance evidence for cert export-preview / cert export
//! (issue #67 slice C): the plan-bound write ceremony — preview never
//! writes the certificate, execution revalidates every binding, drift
//! rejects before write, public bytes only.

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

fn der_bytes(der_hex: &str) -> Vec<u8> {
    (0..der_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&der_hex[i..i + 2], 16).unwrap())
        .collect()
}

fn workspace(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("signet-certexp-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_fixture(dir: &std::path::Path, der_hex: &str) -> std::path::PathBuf {
    let tokens = json!({
        "schema_version": "1.0",
        "tokens": [{
            "label": "TokenA",
            "manufacturer": "Synthetic Manufacturer",
            "model": "Synthetic Model",
            "serial": "8888",
            "certificate_access": "public",
            "certificates": [{
                "type": "x509-signing",
                "der_hex": der_hex,
                "issuer": "Synthetic CA",
                "not_before": "2026-01-01T00:00:00Z",
                "not_after": "2027-01-01T00:00:00Z",
                "key_usage": ["digital-signature"],
                "extended_usage": [],
                "key_id": "k1"
            }],
            "key_ids": ["k1"]
        }]
    });
    let path = dir.join("tokens.json");
    std::fs::write(&path, tokens.to_string()).unwrap();
    path
}

fn cli(args: &[String]) -> (Value, i32) {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(args)
        .output()
        .unwrap();
    (
        serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
            panic!("stdout parses: {}", String::from_utf8_lossy(&output.stdout))
        }),
        output.status.code().unwrap_or(-1),
    )
}

fn s(value: &std::path::Path) -> String {
    value.to_string_lossy().to_string()
}

#[test]
fn preview_never_writes_certificate_and_plan_binds_exactly() {
    let dir = workspace("preview");
    let cert_der = der(21);
    let fixture = write_fixture(&dir, &cert_der);
    let fp = fingerprint(&cert_der);
    let output = dir.join("exported.der");
    let plan_out = dir.join("plan.json");
    let (envelope, code) = cli(&[
        "cert".into(),
        "export-preview".into(),
        "--fixture".into(),
        s(&fixture),
        "--fingerprint".into(),
        fp.clone(),
        "--output".into(),
        s(&output),
        "--plan-out".into(),
        s(&plan_out),
        "--json".into(),
    ]);
    assert_eq!(code, 0);
    assert_eq!(
        envelope["data"]["certificate_written"], false,
        "preview never writes the certificate"
    );
    assert_eq!(envelope["data"]["plan_written"], true);
    assert_eq!(envelope["data"]["preview"]["destination_absent"], true);
    assert!(!output.exists(), "no certificate file exists after preview");
    let plan: Value = serde_json::from_str(&std::fs::read_to_string(&plan_out).unwrap()).unwrap();
    assert_eq!(plan["schema"], "signet.cert.export.plan.v1");
    assert_eq!(plan["fingerprint"], fp);
    assert_eq!(
        plan["fixture_sha256"].as_str().unwrap().len(),
        64,
        "fixture content bound by digest"
    );
    assert_eq!(plan["output"], s(&output));
}

#[test]
fn export_executes_against_valid_plan_and_writes_public_bytes_only() {
    let dir = workspace("roundtrip");
    let cert_der = der(22);
    let fixture = write_fixture(&dir, &cert_der);
    let fp = fingerprint(&cert_der);
    let output = dir.join("exported.der");
    let plan_out = dir.join("plan.json");
    let (_, preview_code) = cli(&[
        "cert".into(),
        "export-preview".into(),
        "--fixture".into(),
        s(&fixture),
        "--fingerprint".into(),
        fp.clone(),
        "--output".into(),
        s(&output),
        "--plan-out".into(),
        s(&plan_out),
        "--json".into(),
    ]);
    assert_eq!(preview_code, 0);
    let (envelope, code) = cli(&[
        "cert".into(),
        "export".into(),
        "--plan".into(),
        s(&plan_out),
        "--json".into(),
    ]);
    assert_eq!(code, 0);
    assert_eq!(envelope["data"]["public_only"], true);
    assert_eq!(envelope["data"]["byte_length"], 6);
    assert_eq!(
        std::fs::read(&output).unwrap(),
        der_bytes(&cert_der),
        "exact public DER bytes"
    );
    let serialized = envelope.to_string();
    assert!(!serialized.contains("8888"), "serial never leaks");
}

#[test]
fn export_rejects_drift_and_collisions_before_write() {
    let dir = workspace("drift");
    let cert_der = der(23);
    let fixture = write_fixture(&dir, &cert_der);
    let fp = fingerprint(&cert_der);
    let output = dir.join("exported.der");
    let plan_out = dir.join("plan.json");
    cli(&[
        "cert".into(),
        "export-preview".into(),
        "--fixture".into(),
        s(&fixture),
        "--fingerprint".into(),
        fp.clone(),
        "--output".into(),
        s(&output),
        "--plan-out".into(),
        s(&plan_out),
        "--json".into(),
    ]);
    // 1. Changed token fixture — digest mismatch must reject.
    let modified = dir.join("tokens2.json");
    let mut drifted = std::fs::read_to_string(&fixture).unwrap();
    drifted = drifted.replace("8888", "9999");
    std::fs::write(&modified, drifted).unwrap();
    let mut plan: Value =
        serde_json::from_str(&std::fs::read_to_string(&plan_out).unwrap()).unwrap();
    plan["fixture"] = json!(s(&modified));
    std::fs::write(&plan_out, plan.to_string()).unwrap();
    let (env1, code1) = cli(&[
        "cert".into(),
        "export".into(),
        "--plan".into(),
        s(&plan_out),
        "--json".into(),
    ]);
    assert_ne!(code1, 0);
    assert_eq!(env1["error"]["code"], "cert-export-invalid-criteria");
    assert!(!output.exists(), "no write on fixture drift");

    // 2. Restore correct fixture binding; destination collision rejects.
    let plan_text = std::fs::read_to_string(&plan_out).unwrap();
    let mut plan: Value = serde_json::from_str(&plan_text).unwrap();
    plan["fixture"] = json!(s(&fixture));
    std::fs::write(&plan_out, plan.to_string()).unwrap();
    std::fs::write(&output, b"preexisting").unwrap();
    let (env2, code2) = cli(&[
        "cert".into(),
        "export".into(),
        "--plan".into(),
        s(&plan_out),
        "--json".into(),
    ]);
    assert_ne!(code2, 0);
    assert_eq!(env2["error"]["code"], "cert-export-destination-exists");
    assert_eq!(
        std::fs::read(&output).unwrap(),
        b"preexisting",
        "collision never overwrites"
    );

    // 3. Malformed plans reject exactly.
    std::fs::remove_file(&output).unwrap();
    let bad = dir.join("bad.json");
    std::fs::write(&bad, r#"{"schema":"wrong"}"#).unwrap();
    let (env3, code3) = cli(&[
        "cert".into(),
        "export".into(),
        "--plan".into(),
        s(&bad),
        "--json".into(),
    ]);
    assert_ne!(code3, 0);
    assert_eq!(env3["error"]["code"], "cert-export-plan-malformed");
    assert!(!output.exists());
}

#[test]
fn preview_rejects_preexisting_destination_and_unknown_certificate() {
    let dir = workspace("preval");
    let cert_der = der(24);
    let fixture = write_fixture(&dir, &cert_der);
    let fp = fingerprint(&cert_der);
    let output = dir.join("exported.der");
    std::fs::write(&output, b"taken").unwrap();
    let (env1, code1) = cli(&[
        "cert".into(),
        "export-preview".into(),
        "--fixture".into(),
        s(&fixture),
        "--fingerprint".into(),
        fp,
        "--output".into(),
        s(&output),
        "--json".into(),
    ]);
    assert_ne!(code1, 0);
    assert_eq!(env1["error"]["code"], "cert-export-destination-exists");
    assert_eq!(std::fs::read(&output).unwrap(), b"taken");

    let absent = "ef".repeat(32);
    let output2 = dir.join("other.der");
    let (env2, code2) = cli(&[
        "cert".into(),
        "export-preview".into(),
        "--fixture".into(),
        s(&fixture),
        "--fingerprint".into(),
        absent,
        "--output".into(),
        s(&output2),
        "--json".into(),
    ]);
    assert_ne!(code2, 0);
    assert_eq!(env2["error"]["code"], "cert-export-not-found");
}
