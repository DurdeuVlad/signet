#![cfg(windows)]

use signet::{
    diagnostics::{CheckPreview, DoctorPreview},
    identity::IdentityEntry,
    output_safety::{REDACTED_VALUE, is_bounded_ascii, is_display_text, is_machine_text},
    pdf_parse::SignatureFieldReport,
    result::{ErrorKind::*, PdfInspectData, ResultData, ResultEnvelope, SemanticError, Status},
};

#[test]
fn semantic_taxonomy_has_documented_status_reason_and_exit_mapping() {
    let cases = [
        (InvalidInput, "invalid-input", Status::Invalid, 2),
        (InvalidSignature, "invalid-signature", Status::Invalid, 3),
        (
            IndeterminateTrust,
            "indeterminate-trust",
            Status::Indeterminate,
            4,
        ),
        (MissingToken, "missing-token", Status::Blocked, 5),
        (IoFailure, "io-failure", Status::Failed, 6),
        (OperationBlocked, "operation-blocked", Status::Blocked, 3),
        (OperationalFailure, "operational-failure", Status::Failed, 6),
        (Unknown, "outcome-unknown", Status::Unknown, 6),
        (BatchPartial, "batch-partial", Status::Failed, 7),
    ];

    for (kind, code, status, exit) in cases {
        let envelope = ResultEnvelope::failure("cli", SemanticError::canonical(kind));
        assert_eq!(envelope.status(), status);
        assert_eq!(envelope.exit_code(), exit);

        let json = envelope.render_json();
        assert!(json.starts_with("{\"schema_version\":\"1.0\",\"operation\":\"cli\""));
        assert!(json.contains(&format!("\"status\":\"{}\"", status.as_str())));
        assert!(json.contains("\"data\":{}"));
        assert!(json.contains("\"warnings\":[]"));
        assert!(json.contains(&format!("\"code\":\"{code}\"")));
        assert!(json.contains("\"retryable\":false"));

        let human = envelope.render_human();
        assert!(human.contains("operation=cli"));
        assert!(human.contains(&format!("status={}", status.as_str())));
        assert!(human.contains(&format!("reason={code}")));
    }
}

#[test]
fn identity_list_json_escapes_dynamic_names() {
    let entry = IdentityEntry {
        id: "id:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        name: "Business \"synthetic\" Caf\u{e9}".to_string(),
    };
    let json = ResultEnvelope::success("identity-list", ResultData::IdentityList(vec![entry]), &[])
        .render_json();
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(
        parsed["data"]["identities"][0]["name"],
        "Business \"synthetic\" Caf\u{e9}"
    );
}

const PIN_CANARY: &str = "synthetic-pin-canary-3f9a";
const CREDENTIAL_CANARY: &str = "synthetic-credential-canary-b52c";
static REPEATED_WARNINGS: &[&str] = &["physical-locality-and-os-network-unverified"; 9];

#[test]
fn output_text_rules_bound_machine_human_and_display_text() {
    assert!(is_machine_text("inspect-path"));
    assert!(!is_machine_text("SYNTHETIC-PIN-CANARY"));
    assert!(!is_machine_text("synthetic-credential-canary\n"));
    assert!(!is_machine_text(&"a".repeat(65)));
    assert!(is_bounded_ascii("Invalid input path.", 256));
    assert!(!is_bounded_ascii("line\nbreak", 256));
    assert!(!is_bounded_ascii(&"x".repeat(257), 256));
    assert!(is_display_text("Café 团队", 80));
    assert!(!is_display_text("bad\u{202e}name", 80));
    assert!(!is_display_text("bad\u{2028}name", 80));
    assert!(!is_display_text("bad\u{2029}name", 80));
    assert!(!is_display_text(&"x".repeat(81), 80));
}

#[test]
fn unsafe_machine_fields_are_redacted_in_json_and_human_output() {
    let success = ResultEnvelope::success(CREDENTIAL_CANARY, ResultData::Empty, &[PIN_CANARY]);
    for output in [success.render_json(), success.render_human()] {
        assert!(!output.contains(PIN_CANARY));
        assert!(!output.contains(CREDENTIAL_CANARY));
        assert!(output.contains("output-field-redacted"));
    }

    let warning = "physical-locality-and-os-network-unverified";
    let bounded = ResultEnvelope::success("inspect-path", ResultData::Empty, REPEATED_WARNINGS);
    assert_eq!(bounded.render_json().matches(warning).count(), 8);

    let error = SemanticError::new(InvalidInput, PIN_CANARY, CREDENTIAL_CANARY);
    let failure = ResultEnvelope::failure("cli", error);
    for output in [failure.render_json(), failure.render_human()] {
        assert!(!output.contains(PIN_CANARY));
        assert!(!output.contains(CREDENTIAL_CANARY));
        assert!(output.contains("output-field-redacted"));
        assert!(output.contains("Output field redacted."));
    }
}

#[test]
fn unsafe_identity_fields_are_redacted_and_list_output_is_bounded() {
    let entries = vec![
        IdentityEntry {
            id: PIN_CANARY.to_string(),
            name: "safe".to_string(),
        },
        IdentityEntry {
            id: "id:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            name: "synthetic-document-canary-e91d\n".to_string(),
        },
        IdentityEntry {
            id: "id:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            name: CREDENTIAL_CANARY.repeat(3),
        },
    ];
    let envelope = ResultEnvelope::success("identity-list", ResultData::IdentityList(entries), &[]);
    for output in [envelope.render_json(), envelope.render_human()] {
        assert!(!output.contains(PIN_CANARY));
        assert!(!output.contains(CREDENTIAL_CANARY));
        assert!(!output.contains("synthetic-document-canary-e91d\n"));
        assert!(output.contains("output-field-redacted"));
        assert!(output.contains(REDACTED_VALUE));
    }

    let oversized: Vec<IdentityEntry> = (0..300)
        .map(|index| IdentityEntry {
            id: format!("id:{index:032x}"),
            name: format!("name{index}"),
        })
        .collect();
    let json = ResultEnvelope::success("identity-list", ResultData::IdentityList(oversized), &[])
        .render_json();
    assert!(json.len() < 40_000);
    assert!(json.contains("name255"));
    assert!(!json.contains("name256"));
}

#[test]
fn pdf_inspect_dynamic_fields_are_bounded_and_control_safe() {
    let hostile = format!("{CREDENTIAL_CANARY}\nwarning=fake");
    let field = SignatureFieldReport {
        name: Some(hostile.clone()),
        filled: true,
        byte_range: Some((0..65).collect()),
        subfilter: Some("ETSI.CAdES.detached".to_string()),
        signing_time: Some("bad\u{202e}".to_string()),
        contents: None,
    };
    let data = PdfInspectData {
        sha256: CREDENTIAL_CANARY.to_string(),
        byte_length: 1,
        limit_bytes: 2,
        pdf_state: "parseable",
        signature_state: "filled-signature-fields",
        signature_fields: Some(vec![field; 1025]),
    };
    let envelope =
        ResultEnvelope::success("pdf-inspect", ResultData::PdfInspect(Box::new(data)), &[]);
    for output in [envelope.render_json(), envelope.render_human()] {
        assert!(!output.contains(CREDENTIAL_CANARY));
        assert!(!output.contains('\u{202e}'));
        assert!(output.contains("output-field-redacted"));
        assert!(output.contains("ETSI.CAdES.detached"));
    }
    let json: serde_json::Value = serde_json::from_str(&envelope.render_json()).unwrap();
    assert_eq!(
        json["data"]["signature_fields"].as_array().unwrap().len(),
        1024
    );
    assert!(json["data"]["signature_fields"][0]["byte_range"].is_null());
}

#[test]
fn doctor_preview_dynamic_text_is_sanitized_in_both_renderers() {
    let preview = DoctorPreview {
        checks_run: false,
        network_mode: "offline-default",
        network_contact: false,
        network_authorization: "separate-online-opt-in-required",
        token_access: false,
        token_login: false,
        browser_launch: false,
        persistent_write: false,
        checks: vec![CheckPreview {
            id: "network-target-1".to_string(),
            kind: "network",
            state: "proposed-not-run",
            readiness: "indeterminate",
            description: "safe",
            data_sent: "none",
            target: format!("https://example.test/{CREDENTIAL_CANARY}\n"),
            side_effects: "none",
        }],
    };
    let envelope = ResultEnvelope::success(
        "doctor-preview",
        ResultData::DoctorPreview(Box::new(preview)),
        &[],
    );
    for output in [envelope.render_json(), envelope.render_human()] {
        assert!(!output.contains(CREDENTIAL_CANARY));
        assert!(output.contains(REDACTED_VALUE));
    }
}
