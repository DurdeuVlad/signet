#![cfg(windows)]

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

#[test]
fn visible_preview_reports_bound_metadata_without_side_effects() {
    // Library-level: the plan-metadata validator binds placement, hashes
    // and side-effect flags with no file/token/network activity by
    // construction (pure function, no path arguments exist).
    let preview = preview_plan(&valid_visible()).unwrap();
    assert_eq!(preview.input_sha256, SOURCE);
    assert_eq!(preview.certificate_sha256, CERT);
    assert_eq!(preview.output_identity, "synthetic-output.pdf");
    let placement = preview.placement.unwrap();
    assert_eq!(placement.page, 1);
    assert_eq!(placement.declared_page_count, 1);
    assert_eq!(
        placement.rect_millionths,
        [40_000_000, 40_000_000, 180_000_000, 50_000_000]
    );
    assert_eq!(
        placement.coordinate_space,
        "unrotated-crop-box-lower-left-x-right-y-up"
    );
    assert_eq!(placement.rotation_transform, "not-evaluated");
    assert!(!preview.plan_executable);
    assert!(preview.preview_not_signed);
    assert!(!preview.preview_file_read);
    assert!(!preview.preview_token_access);
    assert!(!preview.preview_network_access);
    assert!(!preview.preview_persistent_write);
    // field_name-bearing plans validate identically (02.01 generation).
    let with_field = valid_visible().replace(
        r#"{"name":"mode""#,
        r#"{"name":"field_name","value":"SignetSignature-1"},{"name":"mode""#,
    );
    assert!(preview_plan(&with_field).unwrap().placement.is_some());
}

#[test]
fn invisible_and_exact_boundary_placements_are_valid() {
    let invisible = plan(r#"{"name":"mode","value":"invisible"}"#);
    assert!(preview_plan(&invisible).unwrap().placement.is_none());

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
fn invalid_requests_fail_closed() {
    // Wrong operation is rejected distinctly.
    let wrong_operation = valid_visible().replace(
        r#""operation":"pdf-sign""#,
        r#""operation":"synthetic-sign""#,
    );
    assert_eq!(
        preview_plan(&wrong_operation).unwrap_err(),
        PdfSignPreviewError::UnsupportedOperation
    );
    // Malformed plan text is rejected as invalid.
    assert!(matches!(
        preview_plan("{").unwrap_err(),
        PdfSignPreviewError::Plan(_)
    ));
    // Invalid geometry is rejected before any placement is produced.
    let invalid_geometry = visible("0", "1", "612", "792", "40,40,10,10");
    assert_eq!(
        preview_plan(&invalid_geometry).unwrap_err(),
        PdfSignPreviewError::InvalidPlacement
    );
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
