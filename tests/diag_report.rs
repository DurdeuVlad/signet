//! Acceptance evidence for redacted diagnostic reports (slice 13.04):
//! synthetic secrets and unnecessary identifiers absent in text AND
//! JSON; publication only to explicit non-existing destinations.

use serde_json::json;
use signet::diag_report::{publish_report, redact_value, render_json, render_text};

/// Secret-shaped fields are redacted in both renderings while
/// legitimate diagnostic content survives exactly.
#[test]
fn secrets_absent_in_text_and_json() {
    let mut payload = json!({
        "operation": "doctor-preview",
        "verdict": "degraded",
        "certificate_sha256": "ab12cd34",
        "user_pin": "1234-SECRET-PIN",
        "token_password": "hunter2",
        "nested": {
            "private_key": "deadbeef",
            "contact_email": "person@example.com",
            "key_identifier_hex": "aa".repeat(40),
        },
        "checks": ["clock", "module"]
    });
    redact_value(&mut payload);
    let json_out = render_json(&payload);
    let text_out = render_text(&payload);
    for rendering in [&json_out, &text_out] {
        assert!(!rendering.contains("1234-SECRET-PIN"), "pin absent");
        assert!(!rendering.contains("hunter2"), "password absent");
        assert!(!rendering.contains("person@example.com"), "email absent");
        assert!(
            !rendering.contains(&"aa".repeat(40)),
            "long hex identifier absent"
        );
    }
    // Legitimate content survives — redaction is exact, not carpet
    // bombing.
    assert!(json_out.contains("degraded"), "verdict survives");
    assert!(json_out.contains("ab12cd34"), "fingerprint survives");
    assert!(
        text_out.contains("operation=doctor-preview"),
        "text rendering carries semantics"
    );
    // Structure preserved: redacted fields are marked, not deleted.
    assert!(json_out.contains("[redacted-sensitive-field]"));
    assert!(json_out.contains("[redacted-email-shape]"));
}

/// Text and JSON carry identical semantics: every scalar leaf appears
/// in both renderings.
#[test]
fn text_and_json_semantics_match() {
    let mut payload = json!({
        "a": {"b": "value1", "c": 42, "d": true},
        "list": ["x", "y"]
    });
    redact_value(&mut payload);
    let json_out = render_json(&payload);
    let text_out = render_text(&payload);
    for needle in ["value1", "42", "true", "x", "y"] {
        assert!(json_out.contains(needle), "json carries {needle}");
        assert!(text_out.contains(needle), "text carries {needle}");
    }
    assert!(
        text_out.contains("a.b=value1"),
        "dotted paths preserve structure"
    );
}

/// Publication: writes exactly once to a non-existing destination;
/// collision rejects with zero overwrite.
#[test]
fn publication_is_explicit_and_no_overwrite() {
    let dir = std::env::temp_dir().join(format!(
        "signet-diagreport-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let destination = dir.join("report.json");
    let content = r#"{"redacted":true}"#;
    publish_report(&destination, content).expect("publishes");
    assert_eq!(
        std::fs::read_to_string(&destination).unwrap(),
        content,
        "exact bytes"
    );
    // Second publish to the same path: rejected, original intact.
    let error = publish_report(&destination, r#"{"other":1}"#).expect_err("collision rejects");
    assert!(matches!(
        error,
        signet::diag_report::ReportPublishError::Rejected(_)
    ));
    assert_eq!(
        std::fs::read_to_string(&destination).unwrap(),
        content,
        "no overwrite"
    );
}

/// Redaction recursion reaches deeply nested arrays and objects.
#[test]
fn redaction_is_recursive() {
    let mut payload = json!({
        "level1": [{"level2": [{"level3": {"pin_code": "9999"}}]}]
    });
    redact_value(&mut payload);
    let json_out = render_json(&payload);
    assert!(!json_out.contains("9999"), "deeply nested secrets redacted");
    assert!(json_out.contains("[redacted-sensitive-field]"));
}

/// Structural: the publish path composes the shared no-overwrite
/// machinery — no separate filesystem semantics invented here.
#[test]
fn publication_composes_shared_machinery() {
    let source =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/diag_report.rs"))
            .unwrap();
    assert!(
        source.contains("publish_new_file"),
        "uses the shared publish path"
    );
    // No upload/share machinery exists: sharing is a separate authorized
    // act this module does not perform.
    assert!(!source.contains("http"), "no upload machinery");
    assert!(!source.contains("socket"), "no network machinery");
}
