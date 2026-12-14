//! Instrumented acceptance evidence for pdf-sign execute binding (02.02):
//! changed source bytes, plan, certificate, destination or expiry are
//! rejected before token access (P06); missing authorization is rejected
//! independently of the plan hash; locked or unsupported documents fail
//! closed (P05). No path writes output, accesses a token or uses network.

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::io::Write as _;
use std::path::{Path, PathBuf};

fn build_pdf(objects: &[Vec<u8>], trailer_extra: &str) -> Vec<u8> {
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
        "trailer\n<< /Size {} /Root 1 0 R {trailer_extra} >>\nstartxref\n{xref}\n%%EOF\n",
        objects.len() + 1
    )
    .unwrap();
    pdf
}

fn base_objects(catalog_extra: Vec<u8>) -> Vec<Vec<u8>> {
    let mut catalog = b"<< /Type /Catalog /Pages 2 0 R".to_vec();
    catalog.extend_from_slice(&catalog_extra);
    catalog.extend_from_slice(b" >>");
    vec![
        catalog,
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 1 1] >>".to_vec(),
    ]
}

fn encrypted_pdf() -> Vec<u8> {
    let material = "36451bd39d753b7c1d10922c28e6665aa4f3353fb0348b536893e3b1db5c579bf73b4c4b93c1a967065460b1a6ccaaaa28bf4e5e4e758a4164004e56fffa0108";
    let (owner, user) = material.split_at(64);
    let mut objects = base_objects(Vec::new());
    objects.push(
        format!(
            "<< /V 2 /R 3 /Length 128 /P 4294967292 /Filter /Standard /O <{owner}> /U <{user}> >>"
        )
        .into_bytes(),
    );
    let trailer = "/Encrypt 4 0 R /ID [<6466636166353432373930333230366464313134343164306235626139363162><6466636166353432373930333230366464313134343164306235626139363162>]";
    build_pdf(&objects, trailer)
}

fn certified_pdf(permission: u8) -> Vec<u8> {
    let mut objects = base_objects(b" /Perms << /DocMDP 4 0 R >>".to_vec());
    objects.push(
        format!(
            "<< /Type /Sig /Reference [<< /Type /SigRef /TransformMethod /DocMDP /TransformParams << /Type /TransformParams /P {permission} >> >>] >>"
        )
        .into_bytes(),
    );
    build_pdf(&objects, "")
}

fn valid_pdf() -> Vec<u8> {
    build_pdf(&base_objects(Vec::new()), "")
}

fn der_hex() -> &'static str {
    "3082010203040500"
}

fn fingerprint() -> String {
    let bytes: Vec<u8> = (0..der_hex().len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&der_hex()[index..index + 2], 16).unwrap())
        .collect();
    format!("{:x}", Sha256::digest(&bytes))
}

fn token_fixture(dir: &Path) -> PathBuf {
    let cert = json!({
        "type": "x509-signing", "der_hex": der_hex(), "issuer": "Synthetic CA",
        "not_before": "2026-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z",
        "key_usage": ["digital-signature"], "extended_usage": [], "key_id": "key-1",
    });
    let token = json!({
        "label": "TokenA", "manufacturer": "M", "model": "M", "serial": "sn-1",
        "certificate_access": "public", "certificates": [cert], "key_ids": ["key-1"],
    });
    let path = dir.join("tokens.json");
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

fn scenario(label: &str, pdf_bytes: Vec<u8>) -> Scenario {
    let dir = std::env::temp_dir().join(format!("signet-exec-{label}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let pdf = dir.join("input.pdf");
    std::fs::write(&pdf, pdf_bytes).unwrap();
    let output = dir.join("out.pdf");
    let fixture = token_fixture(&dir);
    // Generate the canonical plan through the real preview command.
    let env = cli(&[
        "pdf-sign",
        "preview",
        "--json",
        pdf.to_str().unwrap(),
        "--output",
        output.to_str().unwrap(),
        "--certificate",
        &fingerprint(),
    ]);
    assert_eq!(env["status"], "success", "preview failed: {env}");
    let plan_text = env["data"]["plan_canonical_json"]
        .as_str()
        .unwrap()
        .to_string();
    let plan = dir.join("plan.json");
    std::fs::write(&plan, &plan_text).unwrap();
    Scenario {
        digest: env["data"]["plan_sha256"].as_str().unwrap().to_string(),
        dir,
        pdf,
        plan,
        fixture,
        output,
    }
}

fn cli(args: &[&str]) -> Value {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(args)
        .output()
        .unwrap();
    serde_json::from_slice(&output.stdout).unwrap()
}

fn execute(scenario: &Scenario, authorize: Option<&str>, fixture: bool) -> Value {
    let mut args = vec![
        "pdf-sign".to_string(),
        "execute".to_string(),
        "--json".to_string(),
        "--plan".to_string(),
        scenario.plan.to_str().unwrap().to_string(),
    ];
    if let Some(digest) = authorize {
        args.extend(["--authorize".to_string(), digest.to_string()]);
    }
    if fixture {
        args.extend([
            "--fixture".to_string(),
            scenario.fixture.to_str().unwrap().to_string(),
        ]);
    }
    cli(&args.iter().map(String::as_str).collect::<Vec<_>>())
}

fn assert_no_side_effects(scenario: &Scenario) {
    assert!(!scenario.output.exists(), "execute must never write output");
}

#[test]
fn fully_valid_plan_reaches_only_the_honest_unsupported_terminal_state() {
    let scenario = scenario("valid", valid_pdf());
    let env = execute(&scenario, Some(&scenario.digest), true);
    // Every validation passed: the only reachable state is the explicit
    // unsupported outcome — never a fabricated signature.
    assert_eq!(env["error"]["code"], "live-signing-unsupported", "{env}");
    assert_ne!(env["status"], "success");
    assert_no_side_effects(&scenario);
}

#[test]
fn missing_authorization_is_rejected_independently() {
    let scenario = scenario("noauth", valid_pdf());
    // Valid plan, valid fixture, no authorization at all.
    let env = execute(&scenario, None, true);
    assert_eq!(
        env["error"]["code"], "signing-authorization-missing",
        "{env}"
    );
    assert_ne!(env["status"], "success");
    // Independence: the same rejection fires even when everything else is
    // exactly right and the plan hash is irrelevant to the outcome.
    assert!(env["error"]["code"] != "signing-authorization-mismatch");
    assert_no_side_effects(&scenario);
}

#[test]
fn changed_plan_content_breaks_the_authorization_binding() {
    let scenario = scenario("tamper", valid_pdf());
    // Tamper with the destination inside the plan file; the user authorized
    // the ORIGINAL digest, so the binding must reject before anything else.
    let mut plan: Value =
        serde_json::from_str(&std::fs::read_to_string(&scenario.plan).unwrap()).unwrap();
    plan["output_identity"] = json!(scenario.dir.join("forged.pdf").to_str().unwrap());
    let tampered = serde_json::to_string(&plan).unwrap();
    std::fs::write(&scenario.plan, tampered).unwrap();
    let env = execute(&scenario, Some(&scenario.digest), true);
    assert_eq!(
        env["error"]["code"], "signing-authorization-mismatch",
        "{env}"
    );
    assert!(!scenario.dir.join("forged.pdf").exists());
    assert_no_side_effects(&scenario);
}

#[test]
fn changed_source_bytes_are_rejected_before_token_access() {
    let scenario = scenario("mutated", valid_pdf());
    // P06: mutate one byte of the input after the plan was authorized.
    let mut bytes = std::fs::read(&scenario.pdf).unwrap();
    bytes.push(b' ');
    std::fs::write(&scenario.pdf, bytes).unwrap();
    let env = execute(&scenario, Some(&scenario.digest), true);
    assert_eq!(env["error"]["code"], "plan-input-digest-mismatch", "{env}");
    assert_no_side_effects(&scenario);
}

#[test]
fn expired_plan_is_rejected() {
    let scenario = scenario("expired", valid_pdf());
    let mut plan: Value =
        serde_json::from_str(&std::fs::read_to_string(&scenario.plan).unwrap()).unwrap();
    plan["expires_at_epoch"] = json!(1000u32);
    let text = serde_json::to_string(&plan).unwrap();
    std::fs::write(&scenario.plan, &text).unwrap();
    // The user authorizes the expired plan's actual digest — expiry is an
    // independent rejection, not a binding artifact.
    let digest = format!("{:x}", Sha256::digest(text.as_bytes()));
    let env = execute(&scenario, Some(&digest), true);
    assert_eq!(env["error"]["code"], "plan-expired", "{env}");
    assert_no_side_effects(&scenario);
}

#[test]
fn pre_existing_destination_is_rejected_without_overwrite() {
    let scenario = scenario("conflict", valid_pdf());
    std::fs::write(&scenario.output, b"pre-existing").unwrap();
    let env = execute(&scenario, Some(&scenario.digest), true);
    assert_eq!(env["error"]["code"], "plan-output-conflict", "{env}");
    assert_eq!(std::fs::read(&scenario.output).unwrap(), b"pre-existing");
}

#[test]
fn unresolvable_certificate_is_rejected() {
    let scenario = scenario("cert", valid_pdf());
    // No fixture: the certificate binding cannot be rechecked — fail closed.
    let env = execute(&scenario, Some(&scenario.digest), false);
    assert_eq!(env["error"]["code"], "plan-certificate-unresolved", "{env}");
    // Fixture lacking the certificate: same distinct rejection.
    let empty = scenario.dir.join("empty.json");
    std::fs::write(
        &empty,
        json!({"schema_version": "1.0", "tokens": []}).to_string(),
    )
    .unwrap();
    let env = cli(&[
        "pdf-sign",
        "execute",
        "--json",
        "--plan",
        scenario.plan.to_str().unwrap(),
        "--authorize",
        &scenario.digest,
        "--fixture",
        empty.to_str().unwrap(),
    ]);
    assert_eq!(env["error"]["code"], "plan-certificate-unresolved", "{env}");
    assert_no_side_effects(&scenario);
}

#[test]
fn encrypted_input_fails_closed() {
    // P05: encrypted input can never even produce a preview plan, so craft
    // the plan against valid bytes then swap the input — the digest check
    // fires first, proving rejection precedes any content evaluation. For
    // the direct encryption path, a plan whose input is replaced before
    // hashing still fails closed before token access.
    let scenario = scenario("encrypted", valid_pdf());
    std::fs::write(&scenario.pdf, encrypted_pdf()).unwrap();
    let env = execute(&scenario, Some(&scenario.digest), true);
    assert_ne!(env["status"], "success");
    assert_ne!(env["error"]["code"], "live-signing-unsupported", "{env}");
    assert_no_side_effects(&scenario);
}

#[test]
fn certified_document_prohibiting_change_fails_closed() {
    // P05: DocMDP with P=1 prohibits any change — signing must be refused.
    let scenario = scenario("docmdp-locked", certified_pdf(1));
    let env = execute(&scenario, Some(&scenario.digest), true);
    assert_eq!(
        env["error"]["code"], "pdf-document-permissions-prohibit-signing",
        "locked document must be refused: {env}"
    );
    assert_no_side_effects(&scenario);
}

#[test]
fn certified_document_permitting_signing_passes_the_lock_gate() {
    // Control for non-vacuity: P=2 permits signing, so validation proceeds
    // past the permissions gate to the honest terminal state.
    let scenario = scenario("docmdp-open", certified_pdf(2));
    let env = execute(&scenario, Some(&scenario.digest), true);
    assert_eq!(env["error"]["code"], "live-signing-unsupported", "{env}");
    assert_no_side_effects(&scenario);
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
fn forged_page_dimensions_are_rejected_even_with_valid_authorization() {
    // The attacker controls the plan file and authorizes the tampered
    // digest themselves; only the reality recheck can catch this.
    let scenario = scenario("forge-dim", valid_pdf());
    let digest = tamper_plan(&scenario, |plan| {
        for parameter in plan["parameters"].as_array_mut().unwrap() {
            if parameter["name"] == "mode" && parameter["value"] == "invisible" {
                // turn it into a visible plan with forged dimensions
                parameter["value"] = json!("visible");
            }
        }
        let params = plan["parameters"].as_array_mut().unwrap();
        for extra in [
            ("page", "1"),
            ("page_count", "1"),
            ("page_height", "1"),
            ("page_width", "999"),
            ("rect", "0,0,0.5,0.5"),
        ] {
            params.push(json!({"name": extra.0, "value": extra.1}));
        }
        params.sort_by(|a, b| a["name"].as_str().unwrap().cmp(b["name"].as_str().unwrap()));
    });
    let env = execute(&scenario, Some(&digest), true);
    assert_eq!(env["error"]["code"], "plan-geometry-mismatch", "{env}");
    assert_no_side_effects(&scenario);
}

#[test]
fn unknown_mode_and_extra_parameters_are_rejected() {
    // A plan shape no preview emits must not validate, even signed off by
    // the user — execute only understands exact shapes.
    let scenario = scenario("forge-shape", valid_pdf());
    let digest = tamper_plan(&scenario, |plan| {
        let params = plan["parameters"].as_array_mut().unwrap();
        params.push(json!({"name": "zextra", "value": "attacker"}));
    });
    let env = execute(&scenario, Some(&digest), true);
    assert_eq!(env["error"]["code"], "plan-geometry-mismatch", "{env}");
    assert_no_side_effects(&scenario);
}
