//! Acceptance evidence for safe provider handoff (slice 09.03, cases
//! R04/R05): altered/expired/non-provider plans reject before any
//! browser action; authorized handoff reports handoff_required, never
//! completed_verified.

use signet::renewal_handoff::{HandoffError, HandoffPlan, execute_handoff, validate_handoff_plan};

const NOW: i64 = 1_800_000_000;

fn plan(url: &str, valid_until: i64) -> HandoffPlan {
    HandoffPlan {
        schema_version: "1.0".into(),
        certificate_sha256: "ab".repeat(32),
        provider_url: url.into(),
        valid_until_epoch: valid_until,
    }
}

fn valid_plan() -> HandoffPlan {
    plan("https://digisign.ro/", NOW + 3600)
}

/// R05: authorized handoff launches exactly once and reports
/// handoff_required — completed_verified does not exist in the outcome.
#[test]
fn authorized_handoff_reports_handoff_required_only() {
    let mut launches = Vec::new();
    let outcome = execute_handoff(&valid_plan(), NOW, |url| {
        launches.push(url.to_string());
        Ok(())
    })
    .expect("handoff succeeds");
    assert_eq!(outcome.status, "handoff_required");
    assert!(
        !outcome.renewal_completed,
        "renewal is never completed by a handoff"
    );
    assert!(!outcome.certificate_replaced);
    assert_eq!(
        launches,
        vec!["https://digisign.ro/"],
        "exactly one launch, exact URL"
    );
    // The vocabulary proof: no serialized outcome can claim verification.
    let json = serde_json::to_string(&outcome).unwrap();
    assert!(!json.contains("completed_verified"));
    assert!(
        json.contains("\"renewal_completed\":false"),
        "completion is asserted false, never true"
    );
}

/// R04 matrix: expired plans and non-provider URLs reject with ZERO
/// launches — validation strictly precedes browser action.
#[test]
fn invalid_plans_never_launch() {
    let mut launches = 0u32;
    let mut attempt = |p: &HandoffPlan| {
        execute_handoff(p, NOW, |_| {
            launches += 1;
            Ok(())
        })
    };
    // Expired.
    assert_eq!(
        attempt(&plan("https://digisign.ro/", NOW - 1)).expect_err("expired"),
        HandoffError::PlanExpired
    );
    // Exact boundary: valid_until == now is expired.
    assert_eq!(
        attempt(&plan("https://digisign.ro/", NOW)).expect_err("boundary expired"),
        HandoffError::PlanExpired
    );
    // Non-provider host.
    assert_eq!(
        attempt(&plan("https://evil.example/", NOW + 3600)).expect_err("wrong host"),
        HandoffError::NonProviderUrl
    );
    // Suffix lookalike.
    assert_eq!(
        attempt(&plan("https://digisign.ro.evil.example/", NOW + 3600)).expect_err("lookalike"),
        HandoffError::NonProviderUrl
    );
    // Userinfo trick.
    assert_eq!(
        attempt(&plan("https://digisign.ro@evil.example/", NOW + 3600)).expect_err("userinfo"),
        HandoffError::NonProviderUrl
    );
    // Wrong scheme.
    assert_eq!(
        attempt(&plan("http://digisign.ro/", NOW + 3600)).expect_err("cleartext"),
        HandoffError::NonProviderUrl
    );
    assert_eq!(launches, 0, "no invalid plan ever launched a browser");
    // Legitimate provider paths pass validation.
    assert!(validate_handoff_plan(&plan("https://digisign.ro/renewal", NOW + 3600), NOW).is_ok());
    assert!(validate_handoff_plan(&plan("https://digisign.ro", NOW + 3600), NOW).is_ok());
}

/// Malformed schema rejects; altered plans cannot validate because the
/// schema binding is part of the contract.
#[test]
fn malformed_and_altered_plans_reject() {
    let mut bad = valid_plan();
    bad.schema_version = "2.0".into();
    assert_eq!(
        validate_handoff_plan(&bad, NOW).expect_err("wrong schema"),
        HandoffError::PlanMalformed
    );
    // Launch failure surfaces honestly — never hidden as success.
    let outcome = execute_handoff(&valid_plan(), NOW, |_| Err(()));
    assert_eq!(
        outcome.expect_err("launch failure surfaces"),
        HandoffError::LaunchFailed
    );
}

/// Structural: the plan carries no PIN, identity scan or payment fields.
#[test]
fn plan_carries_no_sensitive_material() {
    let source = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/renewal_handoff.rs"
    ))
    .unwrap();
    // Logic-level scan: no struct FIELD carries sensitive material —
    // doc prose may mention what is excluded by design.
    let struct_body = source.split("pub struct HandoffPlan").nth(1).unwrap();
    let fields = struct_body.split('}').next().unwrap();
    assert!(!fields.contains("pin"), "no PIN field");
    assert!(!fields.contains("payment"), "no payment field");
    assert!(!fields.contains("scan"), "no identity-scan field");
    let json = serde_json::to_string(&valid_plan()).unwrap();
    assert!(!json.contains("\"pin"), "no pin field in serialized plan");
    assert!(!json.contains("\"payment\""));
}
