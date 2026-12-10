#![cfg(windows)]

use std::{
    env, fs,
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
};

use signet::{
    pdf_sign::{PdfSignPreviewError, preview_plan},
    result::{ResultData, ResultEnvelope},
};

const CERT: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const SOURCE: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

fn plan(parameters: &str) -> String {
    format!(
        r#"{{"certificate_sha256":"{CERT}","expected_side_effects":["read-input","token-use","write-output"],"expires_at_epoch":1893553445,"input_identity":"synthetic-input","input_sha256":"{SOURCE}","operation":"pdf-sign","output_identity":"synthetic-output.pdf","parameters":[{parameters}],"policy_network":"offline","policy_trust":"unverified","schema_version":"1.0"}}"#
    )
}

fn visible(page: &str, count: &str, width: &str, height: &str, rect: &str) -> String {
    plan(&format!(
        r#"{{"name":"mode","value":"visible"}},{{"name":"page","value":"{page}"}},{{"name":"page_count","value":"{count}"}},{{"name":"page_height","value":"{height}"}},{{"name":"page_width","value":"{width}"}},{{"name":"rect","value":"{rect}"}}"#
    ))
}

fn valid_visible() -> String {
    visible("1", "1", "612", "792", "40,40,180,50")
}

fn run(input: &str, args: &[&str], directory: Option<&Path>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_signet"));
    command
        .args(["pdf-sign", "preview"])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(directory) = directory {
        command.current_dir(directory);
    }
    let mut child = command.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn json(output: &Output) -> serde_json::Value {
    serde_json::from_slice(&output.stdout).unwrap()
}

fn fixture(name: &str) -> std::path::PathBuf {
    let path = env::temp_dir().join(format!("signet-pdf-preview-{name}-{}", std::process::id()));
    fs::create_dir(&path).unwrap();
    path
}

#[test]
fn visible_preview_reports_bound_metadata_and_writes_nothing() {
    let directory = fixture("success");
    let input = valid_visible();
    let human = run(&input, &[], Some(&directory));
    let machine = run(&input, &["--json"], Some(&directory));
    assert_eq!(human.status.code(), Some(0));
    assert_eq!(machine.status.code(), Some(0));
    assert!(human.stderr.is_empty() && machine.stderr.is_empty());

    let text = String::from_utf8(human.stdout).unwrap();
    let machine_text = String::from_utf8_lossy(&machine.stdout);
    let value = json(&machine);
    assert_eq!(value["operation"], "pdf-sign-preview");
    let expected = serde_json::json!({
        "certificate_sha256": CERT,
        "input_sha256": SOURCE,
        "output_identity": "synthetic-output.pdf",
        "placement": {
            "coordinate_space": "unrotated-crop-box-lower-left-x-right-y-up",
            "declared_page_count": 1,
            "page": 1,
            "rect_millionths": [40_000_000, 40_000_000, 180_000_000, 50_000_000],
            "rotation_transform": "not-evaluated",
            "unit": "pdf-user-space-1-72-inch-before-userunit"
        },
        "plan_executable": false,
        "preview_file_read": false,
        "preview_network_access": false,
        "preview_not_signed": true,
        "preview_persistent_write": false,
        "preview_token_access": false,
        "validation": "plan-metadata-only"
    });
    assert_eq!(value["data"], expected);
    assert!(text.contains(&format!("input_sha256={SOURCE}")));
    assert!(text.contains(&format!("certificate_sha256={CERT}")));
    assert!(text.contains("output_identity=synthetic-output.pdf"));
    assert!(text.contains("preview_network_access=false"));
    assert!(text.contains("placement.rect_millionths=[40000000,40000000,180000000,50000000]"));
    assert_eq!(value["warnings"].as_array().unwrap().len(), 4);
    assert!(!machine_text.contains("output-field-redacted"));
    assert!(!text.contains("synthetic-input"));
    assert!(!machine_text.contains("synthetic-input"));
    assert_eq!(fs::read_dir(&directory).unwrap().count(), 0);
    fs::remove_dir(directory).unwrap();
}

#[test]
fn invisible_and_exact_boundary_placements_are_valid() {
    let invisible = plan(r#"{"name":"mode","value":"invisible"}"#);
    let output = run(&invisible, &["--json"], None);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(json(&output)["data"]["placement"], serde_json::Value::Null);
    let human = run(&invisible, &[], None);
    let text = String::from_utf8(human.stdout).unwrap();
    assert!(text.contains("placement=none"));

    let input = visible(
        "1024",
        "1024",
        "1000000",
        "1000000",
        "999999.999999,999999.999999,0.000001,0.000001",
    );
    let placement = preview_plan(&input).unwrap().placement.unwrap();
    assert_eq!(placement.page, 1024);
    assert_eq!(placement.declared_page_count, 1024);
    assert_eq!(placement.rect_millionths[2], 1);
}

#[test]
fn placement_validation_rejects_invalid_geometry() {
    let mut inputs = vec![
        visible("0", "1", "612", "792", "40,40,10,10"),
        visible("2", "1", "612", "792", "40,40,10,10"),
        visible("1", "1025", "612", "792", "40,40,10,10"),
        visible("x", "1", "612", "792", "40,40,10,10"),
        visible("1", "1", "0", "792", "40,40,10,10"),
    ];
    for rect in [
        "-1,40,10,10",
        "40,40,NaN,10",
        "40,40,1e2,10",
        ".5,40,10,10",
        "40,40, 10,10",
        "40,40,10",
        "40,40,0,10",
        "600,40,20,10",
        "40,780,10,20",
        "0.0000001,40,10,10",
        "1000001,40,10,10",
    ] {
        inputs.push(visible("1", "1", "612", "792", rect));
    }
    inputs.push(plan(r#"{"name":"mode","value":"visible"}"#));
    inputs.push(plan(
        r#"{"name":"mode","value":"invisible"},{"name":"signer","value":"secret-marker"}"#,
    ));
    for input in inputs {
        let error = preview_plan(&input).unwrap_err();
        assert_eq!(error, PdfSignPreviewError::InvalidPlacement, "{input}");
    }
}

#[test]
fn invalid_requests_fail_closed_without_echoing_or_writing() {
    let invalid_geometry = visible("0", "1", "612", "792", "40,40,10,10");
    let output = run(&invalid_geometry, &["--json"], None);
    assert_eq!(output.status.code(), Some(2));
    let value = json(&output);
    assert_eq!(value["status"], "invalid");
    assert_eq!(value["data"], serde_json::json!({}));
    assert_eq!(value["error"]["code"], "invalid-signature-placement");
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(!text.contains("synthetic-output.pdf"));
    assert!(!text.contains("synthetic-input"));

    let wrong_operation = valid_visible().replace(
        r#""operation":"pdf-sign""#,
        r#""operation":"synthetic-sign""#,
    );
    let output = run(&wrong_operation, &["--json"], None);
    assert_eq!(json(&output)["error"]["code"], "unsupported-plan-operation");
    let output = run("{", &["--json"], None);
    assert_eq!(json(&output)["error"]["code"], "invalid-plan");

    let directory = fixture("artifacts");
    let output = Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(["pdf-sign", "preview", "--preview-out", "preview.png"])
        .arg("--json")
        .current_dir(&directory)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(json(&output)["error"]["code"], "invalid-arguments");
    assert_eq!(fs::read_dir(&directory).unwrap().count(), 0);
    fs::remove_dir(directory).unwrap();
}

#[test]
fn result_boundary_redacts_unsafe_dynamic_plan_fields() {
    const CANARY: &str = "synthetic-preview-canary";
    let mut preview = preview_plan(&valid_visible()).unwrap();
    preview.input_sha256 = CANARY.to_string();
    preview.output_identity = CANARY.repeat(30);
    preview.certificate_sha256 = CANARY.to_string();

    let envelope = ResultEnvelope::success(
        "pdf-sign-preview",
        ResultData::PdfSignPreview(Box::new(preview)),
        &[],
    );
    for output in [envelope.render_json(), envelope.render_human()] {
        assert!(!output.contains(CANARY));
        assert!(output.contains("[redacted]"));
        assert!(output.contains("output-field-redacted"));
    }
}
