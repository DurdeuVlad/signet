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
fn der_bytes(der_hex: &str) -> Vec<u8> {
    (0..der_hex.len())
        .collect()
fn workspace(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("signet-certexp-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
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
fn s(value: &std::path::Path) -> String {
    value.to_string_lossy().to_string()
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
        plan["fixture_sha256"].as_str().unwrap().len(),
        64,
        "fixture content bound by digest"
    assert_eq!(plan["output"], s(&output));
fn export_executes_against_valid_plan_and_writes_public_bytes_only() {
    let dir = workspace("roundtrip");
    let cert_der = der(22);
    let (_, preview_code) = cli(&[
    assert_eq!(preview_code, 0);
        "export".into(),
        "--plan".into(),
    assert_eq!(envelope["data"]["public_only"], true);
    assert_eq!(envelope["data"]["byte_length"], 6);
        std::fs::read(&output).unwrap(),
        der_bytes(&cert_der),
        "exact public DER bytes"
    let serialized = envelope.to_string();
    assert!(!serialized.contains("8888"), "serial never leaks");
fn export_rejects_drift_and_collisions_before_write() {
    let dir = workspace("drift");
    let cert_der = der(23);
    cli(&[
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
    assert_ne!(code1, 0);
    assert_eq!(env1["error"]["code"], "cert-export-invalid-criteria");
    assert!(!output.exists(), "no write on fixture drift");
    // 2. Restore correct fixture binding; destination collision rejects.
    let plan_text = std::fs::read_to_string(&plan_out).unwrap();
    let mut plan: Value = serde_json::from_str(&plan_text).unwrap();
    plan["fixture"] = json!(s(&fixture));
    std::fs::write(&output, b"preexisting").unwrap();
    let (env2, code2) = cli(&[
    assert_ne!(code2, 0);
    assert_eq!(env2["error"]["code"], "cert-export-destination-exists");
        b"preexisting",
        "collision never overwrites"
    // 3. Malformed plans reject exactly.
    std::fs::remove_file(&output).unwrap();
    let bad = dir.join("bad.json");
    std::fs::write(&bad, r#"{"schema":"wrong"}"#).unwrap();
    let (env3, code3) = cli(&[
        s(&bad),
    assert_ne!(code3, 0);
    assert_eq!(env3["error"]["code"], "cert-export-plan-malformed");
    assert!(!output.exists());
fn preview_rejects_preexisting_destination_and_unknown_certificate() {
    let dir = workspace("preval");
    let cert_der = der(24);
    std::fs::write(&output, b"taken").unwrap();
        fp,
    assert_eq!(env1["error"]["code"], "cert-export-destination-exists");
    assert_eq!(std::fs::read(&output).unwrap(), b"taken");
    let absent = "ef".repeat(32);
    let output2 = dir.join("other.der");
        absent,
        s(&output2),
    assert_eq!(env2["error"]["code"], "cert-export-not-found");
//! Acceptance evidence for certificate export (slice 08.03, source case
//! K07): authorized export creates only the chosen public certificate in
//! a new path, byte-exact; collisions and unknown certificates reject
//! without artifacts; mismatched fixture bytes refuse publication.
use signet::token::{ExportError, export_fixture_certificate};
fn sha256_hex(data: &[u8]) -> String {
    format!("{:x}", sha2::Sha256::digest(data))
/// Smallest structurally valid self-signed-shaped DER-ish payload — the
/// export path treats bytes as opaque, so synthetic content suffices as
/// long as the fixture hash-binding is what is exercised.
fn synthetic_der(tag: u8) -> Vec<u8> {
    let mut bytes = vec![0x30, 0x82, 0x01, 0x00];
    bytes.extend(std::iter::repeat_n(tag, 100));
    bytes
fn directory(tag: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "signet-export-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&path).unwrap();
fn write_fixture(dir: &std::path::Path, der: &[u8]) -> std::path::PathBuf {
    let hex: String = der.iter().map(|b| format!("{b:02x}")).collect();
    let json = format!(
        r#"{{"schema_version":"1.0","tokens":[{{"label":"T","manufacturer":"M","model":"X","serial":"00","certificate_access":"public","certificates":[{{"type":"signing","der_hex":"{hex}","issuer":"CN=S","not_before":"2026-01-01T00:00:00Z","not_after":"2036-01-01T00:00:00Z","key_usage":[],"extended_usage":[],"key_id":"01"}}],"key_ids":["01"]}}]}}"#
    let path = dir.join("fixture.json");
    std::fs::write(&path, json).unwrap();
/// Happy path: export writes exactly the certificate bytes, hash-bound
/// to the reviewed fingerprint, at a new path — nothing else.
fn export_writes_exact_public_bytes_new_path() {
    let dir = directory("happy");
    let der = synthetic_der(0x42);
    let fp = sha256_hex(&der);
    let fixture = write_fixture(&dir, &der);
    let report = export_fixture_certificate(&fixture, &fp, &output).expect("exports");
    assert_eq!(std::fs::read(&output).unwrap(), der, "byte-exact export");
    assert!(!report.private_key_exported, "no private key path exists");
    assert_eq!(report.byte_len, der.len() as u64);
    // Exactly one artifact created.
    let count = std::fs::read_dir(&dir).unwrap().count();
    assert_eq!(count, 2, "fixture plus export — nothing else");
/// Collision: existing destination refuses with zero modification.
fn collision_rejects_without_overwrite() {
    let dir = directory("collision");
    std::fs::write(&output, b"pre-existing precious bytes").unwrap();
    let error = export_fixture_certificate(&fixture, &fp, &output).expect_err("must refuse");
    assert_eq!(error, ExportError::DestinationExists);
        b"pre-existing precious bytes"
/// Unknown fingerprint rejects before any write; malformed fingerprint
/// rejects as invalid criteria.
fn unknown_and_malformed_fingerprints_reject() {
    let dir = directory("unknown");
    let output = dir.join("out.der");
    let missing = sha256_hex(b"nonexistent");
        export_fixture_certificate(&fixture, &missing, &output).expect_err("must refuse"),
        ExportError::CertificateNotFound
        export_fixture_certificate(&fixture, "not-hex", &output).expect_err("invalid"),
        ExportError::InvalidCriteria
    assert!(!output.exists(), "no artifact for rejected exports");
/// A fixture whose hex bytes do not hash to the reviewed fingerprint is
/// lying — the export must not write unreviewed bytes. The hash binding
/// is structural: lookup IS by hash of decoded bytes, so a mismatched
/// fixture simply has no matching certificate.
fn fixture_bytes_are_hash_bound() {
    let dir = directory("binding");
    let real = synthetic_der(0x42);
    let fp_of_real = sha256_hex(&real);
    // Fixture carries DIFFERENT bytes but we ask for fp_of_real — the
    // lookup hashes decoded bytes, so the lying fixture yields nothing.
    let lying = synthetic_der(0x99);
    let fixture = write_fixture(&dir, &lying);
        export_fixture_certificate(&fixture, &fp_of_real, &output).expect_err("must refuse"),
        ExportError::CertificateNotFound,
        "bytes are exported only when their hash equals the reviewed fingerprint"
    // Structural: no private key material can flow — the module has no
    // key access at all.
    let source =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/token.rs")).unwrap();
    let export_fn = source
        .split("pub fn export_fixture_certificate")
        .nth(1)
    let body = export_fn.split("fn hex_decode").next().unwrap();
    assert!(
        !body.contains("PIN") && !body.contains("pin("),
        "no PIN in export"
        body.matches("private_key").count(),
        1,
        "only the attestation field mentions private keys"
}
