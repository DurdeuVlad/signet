#![cfg(windows)]

//! Issue #92 / PVR04 gap evidence: certificate-mismatch and
//! rect-out-of-bounds mutations reject execution even when the attacker
//! re-authorizes the mutated plan — proving the binding is rechecked
//! against reality, not just digest-matched. Source-mutation, dimension
//! forgery, expiry and authorization binding are covered in
//! sign_execute.rs and cited here, not duplicated.

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{io::Write, path::PathBuf};

fn build_pdf(objects: &[Vec<u8>]) -> Vec<u8> {
    let mut pdf = b"%PDF-1.3\n".to_vec();
    let mut offsets = Vec::new();
    for (index, body) in objects.iter().enumerate() {
        offsets.push(pdf.len());
        writeln!(pdf, "{} 0 obj", index + 1).unwrap();
        pdf.extend_from_slice(body);
        pdf.extend_from_slice(b"\nendobj\n");
    }
    let xref = pdf.len();
    write!(pdf, "xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).unwrap();
    for offset in offsets {
        writeln!(pdf, "{offset:010} 00000 n ").unwrap();
    }
    write!(
        pdf,
        "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
        objects.len() + 1
    )
    .unwrap();
    pdf
}

fn valid_pdf() -> Vec<u8> {
    build_pdf(&[
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] /MediaBox [0 0 600 800] >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 600 800] >>".to_vec(),
    ])
}

fn der_hex() -> &'static str {
    "3082010203040500"
}

fn fingerprint_of(hex: &str) -> String {
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).unwrap())
        .collect();
    format!("{:x}", Sha256::digest(&bytes))
}

fn token_fixture(dir: &std::path::Path, hex: &str) -> PathBuf {
    let cert = json!({
        "type": "x509-signing", "der_hex": hex, "issuer": "Synthetic CA",
        "not_before": "2026-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z",
        "key_usage": ["digital-signature"], "extended_usage": [], "key_id": "key-1",
    });
    let token = json!({
        "label": "TokenA", "manufacturer": "M", "model": "M", "serial": "sn-1",
        "certificate_access": "public", "certificates": [cert], "key_ids": ["key-1"],
    });
    let path = dir.join(format!("tokens-{}.json", &hex[hex.len() - 4..]));
    std::fs::write(
        &path,
        json!({"schema_version": "1.0", "tokens": [token]}).to_string(),
    )
    .unwrap();
    path
}

struct Scenario {
    dir: PathBuf,
    pdf: PathBuf,
    plan: PathBuf,
    digest: String,
    fixture: PathBuf,
    output: PathBuf,
}

fn cli(args: &[&str]) -> Value {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(args)
        .output()
        .unwrap();
    serde_json::from_slice(&output.stdout).unwrap()
}

fn scenario(label: &str) -> Scenario {
    let dir = std::env::temp_dir().join(format!("signet-pvr04-{label}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let pdf = dir.join("input.pdf");
    std::fs::write(&pdf, valid_pdf()).unwrap();
    let output = dir.join("out.pdf");
    let fixture = token_fixture(&dir, der_hex());
    let env = cli(&[
        "pdf-sign",
        "preview",
        "--json",
        pdf.to_str().unwrap(),
        "--output",
        output.to_str().unwrap(),
        "--certificate",
        &fingerprint_of(der_hex()),
        "--page",
        "1",
        "--rect",
        "0.1,0.1,0.4,0.2",
    ]);
    assert_eq!(env["status"], "success", "preview failed: {env}");
    let plan = dir.join("plan.json");
    std::fs::write(&plan, env["data"]["plan_canonical_json"].as_str().unwrap()).unwrap();
    Scenario {
        digest: env["data"]["plan_sha256"].as_str().unwrap().to_string(),
        dir,
        pdf,
        plan,
        fixture,
        output,
    }
}

fn execute_with(scenario: &Scenario, authorize: &str, fixture: &std::path::Path) -> Value {
    cli(&[
        "pdf-sign",
        "execute",
        "--json",
        "--plan",
        scenario.plan.to_str().unwrap(),
        "--authorize",
        authorize,
        "--fixture",
        fixture.to_str().unwrap(),
    ])
}

fn tamper_plan(scenario: &Scenario, mutate: impl Fn(&mut Value)) -> String {
    let mut plan: Value =
        serde_json::from_str(&std::fs::read_to_string(&scenario.plan).unwrap()).unwrap();
    mutate(&mut plan);
    let text = serde_json::to_string(&plan).unwrap();
    std::fs::write(&scenario.plan, &text).unwrap();
    format!("{:x}", Sha256::digest(text.as_bytes()))
}

#[test]
fn resolvable_but_different_certificate_is_rejected_with_valid_authorization() {
    let scenario = scenario("certmismatch");
    // Strongest attacker model: the plan itself is untouched and carries
    // honest user authorization — but the token presented at execution
    // holds a DIFFERENT certificate than the one preview bound. The
    // fingerprint recheck must reject even though selection resolves.
    let other_der = "3082010203040607";
    let other_fixture = token_fixture(&scenario.dir, other_der);
    assert_ne!(
        fingerprint_of(other_der),
        fingerprint_of(der_hex()),
        "test design: the substitute certificate differs"
    );
    let env = execute_with(&scenario, &scenario.digest, &other_fixture);
    assert_eq!(
        env["error"]["code"], "plan-certificate-unresolved",
        "a different resolvable certificate must reject exactly as a missing one: {env}"
    );
    assert!(!scenario.output.exists(), "no output written");
    // Control: the original fixture passes the certificate gate and
    // reaches only the honest unsupported-signing terminal state.
    let control = execute_with(&scenario, &scenario.digest, &scenario.fixture);
    assert_eq!(
        control["error"]["code"], "live-signing-unsupported",
        "control: unmutated binding passes every gate: {control}"
    );
}

#[test]
fn rect_forged_outside_page_bounds_is_rejected_with_valid_authorization() {
    let scenario = scenario("rectforged");
    // Forge ONLY the rect — dimensions stay honest, so dimension
    // comparison passes and rejection must come from placement
    // validation itself. Re-authorization is honest for the mutated
    // plan, isolating the geometry recheck as the rejecting gate.
    let digest = tamper_plan(&scenario, |plan| {
        let params = plan["parameters"].as_array_mut().unwrap();
        for parameter in params.iter_mut() {
            if parameter["name"] == "rect" {
                // Far outside any real page: millionths-of-unit space.
                parameter["value"] = json!("99999999,99999999,100000000,100000000");
            }
        }
    });
    let env = execute_with(&scenario, &digest, &scenario.fixture);
    assert_eq!(
        env["error"]["code"], "plan-geometry-mismatch",
        "out-of-bounds placement must reject even honestly re-authorized: {env}"
    );
    assert!(!scenario.output.exists(), "no output written");
}

#[test]
fn page_number_beyond_document_is_rejected_with_valid_authorization() {
    let scenario = scenario("pageforged");
    let digest = tamper_plan(&scenario, |plan| {
        let params = plan["parameters"].as_array_mut().unwrap();
        for parameter in params.iter_mut() {
            if parameter["name"] == "page" {
                parameter["value"] = json!("99");
            }
            if parameter["name"] == "page_count" {
                parameter["value"] = json!("99");
            }
        }
    });
    let env = execute_with(&scenario, &digest, &scenario.fixture);
    assert_eq!(
        env["error"]["code"], "plan-geometry-mismatch",
        "a page the document does not have must reject: {env}"
    );
    assert!(!scenario.output.exists(), "no output written");
}
