#![cfg(windows)]

use signet::{
    identity::IdentityEntry,
    result::{ErrorKind::*, ResultData, ResultEnvelope, SemanticError, Status},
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
        let envelope = ResultEnvelope::failure("synthetic-test", SemanticError::canonical(kind));
        assert_eq!(envelope.status(), status);
        assert_eq!(envelope.exit_code(), exit);

        let json = envelope.render_json();
        assert!(json.starts_with("{\"schema_version\":\"1.0\",\"operation\":\"synthetic-test\""));
        assert!(json.contains(&format!("\"status\":\"{}\"", status.as_str())));
        assert!(json.contains("\"data\":{}"));
        assert!(json.contains("\"warnings\":[]"));
        assert!(json.contains(&format!("\"code\":\"{code}\"")));
        assert!(json.contains("\"retryable\":false"));

        let human = envelope.render_human();
        assert!(human.contains("operation=synthetic-test"));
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
