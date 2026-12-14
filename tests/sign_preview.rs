//! Acceptance evidence for document-inspecting pdf-sign preview (02.01):
//! reports source hash/destination/certificate/placement, invalid geometry
//! blocks the plan (P03), and no artifact paths means no file/token/network
//! activity or persistent output (P08).

use serde_json::Value;

mod revocation_data;
use revocation_data::*;

fn hex_bytes(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
        .collect()
}

fn fixture(label: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("signet-signprev-{label}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let pdf = dir.join("input.pdf");
    std::fs::write(&pdf, hex_bytes(REVAC_PDF)).unwrap();
    (dir, pdf)
}

fn cli(args: &[&str]) -> Value {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(args)
        .output()
        .unwrap();
    serde_json::from_slice(&output.stdout).unwrap()
}

fn fp() -> String {
    "ab".repeat(32)
}

fn base_args(pdf: &std::path::Path, dir: &std::path::Path) -> Vec<String> {
    vec![
        "pdf-sign".into(),
        "preview".into(),
        "--json".into(),
        pdf.to_str().unwrap().into(),
        "--output".into(),
        dir.join("out.pdf").to_str().unwrap().into(),
        "--certificate".into(),
        fp(),
    ]
}

#[test]
fn preview_reports_source_destination_certificate_and_placement() {
    let (dir, pdf) = fixture("report");
    let args = base_args(&pdf, &dir);
    let env = cli(&args.iter().map(String::as_str).collect::<Vec<_>>());
    assert_eq!(env["status"], "success", "{env}");
    let data = &env["data"];
    // Source hash is the actual document hash, matching pdf inspect.
    let inspect = std::process::Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(["pdf", "inspect", "--json", pdf.to_str().unwrap()])
        .output()
        .unwrap();
    let inspect: Value = serde_json::from_slice(&inspect.stdout).unwrap();
    assert_eq!(data["input_sha256"], inspect["data"]["sha256"]);
    assert!(
        data["output_identity"]
            .as_str()
            .unwrap()
            .contains("out.pdf")
    );
    assert_eq!(data["certificate_sha256"], fp());
    assert_eq!(
        data["placement"],
        Value::Null,
        "invisible mode has no placement"
    );
    assert_eq!(data["existing_signatures"], 1);
    assert_eq!(data["field_name"], "SignetSignature-1");
    // The emitted plan validates through the existing canonical validator.
    let plan_text = data["plan_canonical_json"].as_str().unwrap();
    let (canonical, digest) = signet::plan::CanonicalPlan::validate_text(plan_text, None).unwrap();
    assert_eq!(digest, data["plan_sha256"]);
    // And through the original sign-preview structural validator.
    signet::pdf_sign::preview_plan(&canonical).unwrap();
    let plan: Value = serde_json::from_str(plan_text).unwrap();
    assert_eq!(plan["operation"], "pdf-sign");
    assert_eq!(plan["input_sha256"], data["input_sha256"]);
}

#[test]
fn invalid_geometry_blocks_the_plan_p03() {
    let (dir, pdf) = fixture("geom");
    // The fixture page is 1x1 user units; 2,2,1,1 is out of bounds.
    for (page_rect, label) in [
        (vec!["--page", "1", "--rect", "2,2,1,1"], "out-of-bounds"),
        (vec!["--page", "1", "--rect", "0,0,0,0"], "zero-size"),
        (
            vec!["--page", "1", "--rect", "-1,0,1,1"],
            "negative-rejected-lexically",
        ),
        (
            vec!["--page", "1", "--rect", "NaN,0,1,1"],
            "nan-rejected-lexically",
        ),
        (vec!["--page", "1", "--rect", "0,0,1"], "too-few-components"),
        (
            vec!["--page", "99", "--rect", "0,0,0.5,0.5"],
            "page-beyond-count",
        ),
        (vec!["--page", "1"], "visible-missing-rect"),
        (vec!["--rect", "0,0,0.5,0.5"], "rect-without-page"),
    ] {
        let mut args = base_args(&pdf, &dir);
        args.extend(page_rect.iter().map(|part| part.to_string()));
        let env = cli(&args.iter().map(String::as_str).collect::<Vec<_>>());
        assert_ne!(env["status"], "success", "{label} must block: {env}");
        assert!(
            env["data"]["plan_canonical_json"].is_null()
                || env["data"].is_null()
                || env["data"] == serde_json::json!({}),
            "{label} must not emit a plan: {env}"
        );
    }
    // Malformed input fails closed rather than producing a plan.
    let bad = dir.join("bad.pdf");
    std::fs::write(&bad, b"not a pdf").unwrap();
    let mut args = base_args(&bad, &dir);
    let env = cli(&args.iter().map(String::as_str).collect::<Vec<_>>());
    assert_ne!(
        env["status"], "success",
        "malformed input fails closed: {env}"
    );
    args.clear();
    // Bad certificate fingerprint is rejected.
    let mut args = base_args(&pdf, &dir);
    let len = args.len();
    args[len - 1] = "zz".into();
    let env = cli(&args.iter().map(String::as_str).collect::<Vec<_>>());
    assert_ne!(env["status"], "success", "bad fingerprint: {env}");
}

#[test]
fn valid_visible_placement_matches_real_crop_box() {
    let (dir, pdf) = fixture("visible");
    let mut args = base_args(&pdf, &dir);
    for part in ["--page", "1", "--rect", "0.1,0.1,0.5,0.5"] {
        args.push(part.into());
    }
    let env = cli(&args.iter().map(String::as_str).collect::<Vec<_>>());
    assert_eq!(env["status"], "success", "{env}");
    let placement = &env["data"]["placement"];
    assert_eq!(placement["page"], 1);
    assert_eq!(
        placement["rect_millionths"],
        serde_json::json!([100000, 100000, 500000, 500000])
    );
    assert_eq!(
        placement["coordinate_space"],
        "unrotated-crop-box-lower-left-x-right-y-up"
    );
    // Plan carries the document-derived page geometry, not caller claims.
    let plan: Value =
        serde_json::from_str(env["data"]["plan_canonical_json"].as_str().unwrap()).unwrap();
    let params: std::collections::HashMap<_, _> = plan["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| (p["name"].as_str().unwrap(), p["value"].as_str().unwrap()))
        .collect();
    assert_eq!(params["page_width"], "1");
    assert_eq!(params["page_height"], "1");
    assert_eq!(params["page_count"], "1");
    assert_eq!(params["mode"], "visible");
}

#[test]
fn no_artifact_paths_means_no_side_effects_p08() {
    let (dir, pdf) = fixture("sidefx");
    let output_path = dir.join("out.pdf");
    let before: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    let args = base_args(&pdf, &dir);
    let env = cli(&args.iter().map(String::as_str).collect::<Vec<_>>());
    assert_eq!(env["status"], "success");
    // No persistent artifact: directory contents unchanged, output absent.
    let after: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(before, after, "preview must not create or modify files");
    assert!(!output_path.exists());
    // Declared side-effect flags are all false.
    let data = &env["data"];
    assert_eq!(data["preview_token_access"], false);
    assert_eq!(data["preview_network_access"], false);
    assert_eq!(data["preview_persistent_write"], false);
    assert_eq!(data["preview_not_signed"], true);
    assert_eq!(data["plan_executable"], false);
}

#[test]
fn field_name_allocation_skips_used_names() {
    let names = vec![
        "SignetSignature-1".to_string(),
        "SignetSignature-2".to_string(),
    ];
    assert_eq!(
        signet::pdf_sign::default_field_name(&names),
        "SignetSignature-3"
    );
    // Non-conforming existing names do not block the sequence.
    let names = vec!["OtherField".to_string()];
    assert_eq!(
        signet::pdf_sign::default_field_name(&names),
        "SignetSignature-1"
    );
}
