//! XML plan flow proofs: preview binding, revalidation honesty,
//! drift detection, expiry and schema enforcement. Synthetic only.

use signet::cms_sign::SyntheticSigner;
use signet::xml_plan::{
    XML_PLAN_SCHEMA, XmlPlanError, plan_from_json, plan_to_json, preview_sign, preview_verify,
    revalidate_plan,
};
use signet::xml_sign::sign_enveloped;

const DOC: &[u8] = br#"<Invoice xmlns="urn:x" xml:id="inv-001"><Amount>100.00</Amount></Invoice>"#;

fn signer() -> Option<SyntheticSigner> {
    SyntheticSigner::generate().ok()
}

#[test]
fn preview_binds_exactly_what_execute_checks() {
    let Some(signer) = signer() else { return };
    let cert = signer.certificate_der().unwrap();
    let (preview, plan) =
        preview_sign(DOC, "inv-001", &cert, "in.xml".to_string(), None, 1000).unwrap();
    assert_eq!(preview.input_sha256, plan.input_sha256);
    assert_eq!(preview.certificate_sha256, plan.certificate_sha256);
    assert_eq!(plan.schema, XML_PLAN_SCHEMA);
    assert_eq!(plan.reference_uri, "#inv-001");
    assert_eq!(plan.expires_at_epoch, 1000 + 900);
    assert!(
        plan.profile_scope.contains("mechanism-proof"),
        "honest scope visible"
    );
    // revalidation passes against unchanged reality
    assert!(revalidate_plan(&plan, DOC, &cert, 1001).is_ok());
}

#[test]
fn input_drift_voids_the_plan() {
    let Some(signer) = signer() else { return };
    let cert = signer.certificate_der().unwrap();
    let (_, plan) = preview_sign(DOC, "inv-001", &cert, "in.xml".to_string(), None, 1000).unwrap();
    let mutated = br#"<Invoice xmlns="urn:x" xml:id="inv-001"><Amount>999.00</Amount></Invoice>"#;
    let result = revalidate_plan(&plan, mutated, &cert, 1001);
    assert_eq!(result, Err(XmlPlanError::InputDrift));
}

#[test]
fn certificate_drift_voids_the_plan() {
    let Some(signer) = signer() else { return };
    let Some(other) = SyntheticSigner::generate().ok() else {
        return;
    };
    let cert = signer.certificate_der().unwrap();
    let (_, plan) = preview_sign(DOC, "inv-001", &cert, "in.xml".to_string(), None, 1000).unwrap();
    let wrong_cert = other.certificate_der().unwrap();
    let result = revalidate_plan(&plan, DOC, &wrong_cert, 1001);
    assert_eq!(result, Err(XmlPlanError::CertificateDrift));
}

#[test]
fn expired_plan_never_executes() {
    let Some(signer) = signer() else { return };
    let cert = signer.certificate_der().unwrap();
    let (_, plan) = preview_sign(DOC, "inv-001", &cert, "in.xml".to_string(), None, 1000).unwrap();
    let result = revalidate_plan(&plan, DOC, &cert, 1000 + 900 + 1);
    assert_eq!(result, Err(XmlPlanError::Expired));
}

#[test]
fn plan_roundtrips_through_json() {
    let Some(signer) = signer() else { return };
    let cert = signer.certificate_der().unwrap();
    let (_, plan) = preview_sign(
        DOC,
        "inv-001",
        &cert,
        "in.xml".to_string(),
        Some("out.xml".to_string()),
        1000,
    )
    .unwrap();
    let json = plan_to_json(&plan).unwrap();
    let restored = plan_from_json(&json).unwrap();
    assert_eq!(plan, restored);
}

#[test]
fn foreign_schema_rejects() {
    let Some(signer) = signer() else { return };
    let cert = signer.certificate_der().unwrap();
    let (_, mut plan) =
        preview_sign(DOC, "inv-001", &cert, "in.xml".to_string(), None, 1000).unwrap();
    plan.schema = "attacker-controlled-schema".to_string();
    let result = revalidate_plan(&plan, DOC, &cert, 1001);
    assert_eq!(result, Err(XmlPlanError::SchemaUnknown));
}

#[test]
fn verify_preview_reports_embedded_signature_facts() {
    let Some(signer) = signer() else { return };
    let signed = sign_enveloped(DOC, "inv-001", &signer).unwrap();
    let preview = preview_verify(&signed, "inv-001").unwrap();
    let verification = preview.verification.expect("signature inspected");
    assert!(verification.digest_matches);
    assert!(verification.signature_valid);
    assert_eq!(preview.operation, "verify");
}

#[test]
fn preview_rejects_absent_target_before_anything() {
    let Some(signer) = signer() else { return };
    let cert = signer.certificate_der().unwrap();
    let result = preview_sign(DOC, "nonexistent", &cert, "in.xml".to_string(), None, 1000);
    assert!(result.is_err(), "absent target fails closed at preview");
}
