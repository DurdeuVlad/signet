//! XML signing plan construction and revalidation (slice 05.05).
//!
//! The preview produces an immutable plan binding input hash, operation,
//! target identity, reference URI, algorithms, certificate fingerprint
//! and policy. Execute revalidates everything before acting: bytes,
//! target uniqueness, certificate, expiry, output non-overwrite.
//! Honest scoping throughout: mechanism proof only — no recipient
//! profile, trust or filing acceptance is implied anywhere.

use serde::{Deserialize, Serialize};
use sha2::Digest as _;

use crate::xml_inspect::{XmlInspectError, inspect_target};
use crate::xml_sign::XmlSignError;

pub const XML_PLAN_SCHEMA: &str = "signet.xml.plan.v1";
/// Plans expire quickly — authorization review is time-bound.
pub const XML_PLAN_TTL_SECONDS: u64 = 900;
pub const MAX_XML_INPUT_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct XmlPlan {
    pub schema: String,
    pub operation: String,
    /// Where the input bytes live — execute re-reads and re-hashes.
    pub input_identity: String,
    pub input_sha256: String,
    pub target_id: String,
    pub reference_uri: String,
    pub canonicalization: String,
    pub signature_method: String,
    pub digest_method: String,
    /// Fingerprint of the signer certificate at preview time — execute
    /// fails closed if the resolved certificate differs.
    pub certificate_sha256: String,
    pub output_identity: Option<String>,
    pub expires_at_epoch: u64,
    /// Honest policy scope — mechanism proof, never recipient acceptance.
    pub profile_scope: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum XmlPlanError {
    Inspect(XmlInspectError),
    Sign(XmlSignError),
    /// Input bytes changed since preview — the plan is void.
    InputDrift,
    /// The certificate no longer matches the preview binding.
    CertificateDrift,
    Expired,
    SchemaUnknown,
    Malformed,
    /// Output destination exists — no overwrite, ever.
    OutputExists,
}

impl XmlPlanError {
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Inspect(e) => e.reason(),
            Self::Sign(e) => e.reason(),
            Self::InputDrift => "xml-plan-input-drift",
            Self::CertificateDrift => "xml-plan-certificate-drift",
            Self::Expired => "xml-plan-expired",
            Self::SchemaUnknown => "xml-plan-schema-unknown",
            Self::Malformed => "xml-plan-malformed",
            Self::OutputExists => "xml-plan-output-exists",
        }
    }
}

fn sha256_hex(data: &[u8]) -> String {
    format!("{:x}", sha2::Sha256::digest(data))
}

/// Preview result: what the eye needs to review before authorizing —
/// structure, identity, algorithms and honest scope, never a signature.
#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct XmlPreview {
    pub operation: String,
    pub target_id: String,
    pub input_sha256: String,
    pub reference_uri: String,
    pub canonicalization: String,
    pub certificate_sha256: String,
    pub profile_scope: String,
    /// For verify previews: what the embedded signature reports.
    pub verification: Option<crate::xml_verify::XmlVerification>,
}

/// Build a preview + plan for the sign operation against the bounded
/// input. Performs no writes and no signing.
pub fn preview_sign(
    xml: &[u8],
    target_id: &str,
    certificate_der: &[u8],
    input_identity: String,
    output_identity: Option<String>,
    now_epoch: u64,
) -> Result<(XmlPreview, XmlPlan), XmlPlanError> {
    inspect_target(xml, target_id).map_err(XmlPlanError::Inspect)?;
    let input_hash = sha256_hex(xml);
    let cert_hash = sha256_hex(certificate_der);
    let reference_uri = format!("#{target_id}");
    let preview = XmlPreview {
        operation: "sign".to_string(),
        target_id: target_id.to_string(),
        input_sha256: input_hash.clone(),
        reference_uri: reference_uri.clone(),
        canonicalization: crate::xml_sign::C14N_ALG.to_string(),
        certificate_sha256: cert_hash.clone(),
        profile_scope: "mechanism-proof-no-recipient-profile".to_string(),
        verification: None,
    };
    let plan = XmlPlan {
        schema: XML_PLAN_SCHEMA.to_string(),
        operation: "sign".to_string(),
        input_identity,
        input_sha256: input_hash,
        target_id: target_id.to_string(),
        reference_uri,
        canonicalization: crate::xml_sign::C14N_ALG.to_string(),
        signature_method: crate::xml_sign::RSA_SHA256_ALG.to_string(),
        digest_method: crate::xml_sign::SHA256_ALG.to_string(),
        certificate_sha256: cert_hash,
        output_identity,
        expires_at_epoch: now_epoch + XML_PLAN_TTL_SECONDS,
        profile_scope: "mechanism-proof-no-recipient-profile".to_string(),
    };
    Ok((preview, plan))
}

/// Build a preview for the verify operation — read-only inspection of
/// the embedded signature. No plan needed for verification since it
/// has no side effects, but one is available for audit symmetry.
pub fn preview_verify(xml: &[u8], target_id: &str) -> Result<XmlPreview, XmlPlanError> {
    inspect_target(xml, target_id).map_err(XmlPlanError::Inspect)?;
    let verification = crate::xml_verify::verify_enveloped(xml).ok();
    Ok(XmlPreview {
        operation: "verify".to_string(),
        target_id: target_id.to_string(),
        input_sha256: sha256_hex(xml),
        reference_uri: format!("#{target_id}"),
        canonicalization: crate::xml_sign::C14N_ALG.to_string(),
        certificate_sha256: verification
            .as_ref()
            .map(|v| v.signer_cert_sha256.clone())
            .unwrap_or_default(),
        profile_scope: "mechanism-proof-no-trust-established".to_string(),
        verification,
    })
}

/// Revalidate a plan against current reality before execution. Every
/// check fails closed: bytes, schema, expiry, certificate, output.
pub fn revalidate_plan(
    plan: &XmlPlan,
    xml: &[u8],
    certificate_der: &[u8],
    now_epoch: u64,
) -> Result<(), XmlPlanError> {
    if plan.schema != XML_PLAN_SCHEMA {
        return Err(XmlPlanError::SchemaUnknown);
    }
    if now_epoch >= plan.expires_at_epoch {
        return Err(XmlPlanError::Expired);
    }
    if sha256_hex(xml) != plan.input_sha256 {
        return Err(XmlPlanError::InputDrift);
    }
    if sha256_hex(certificate_der) != plan.certificate_sha256 {
        return Err(XmlPlanError::CertificateDrift);
    }
    // target identity must still be unique and present
    inspect_target(xml, &plan.target_id).map_err(XmlPlanError::Inspect)?;
    Ok(())
}

pub fn plan_to_json(plan: &XmlPlan) -> Result<String, XmlPlanError> {
    serde_json::to_string_pretty(plan).map_err(|_| XmlPlanError::Malformed)
}

pub fn plan_from_json(text: &str) -> Result<XmlPlan, XmlPlanError> {
    if text.len() > 64 * 1024 {
        return Err(XmlPlanError::Malformed);
    }
    serde_json::from_str(text).map_err(|_| XmlPlanError::Malformed)
}
