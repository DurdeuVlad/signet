//! Offline timestamp readiness preview (slice 03.01).
//!
//! The preview reports what a timestamp operation would need — source
//! hash, requested profile, TSA identity and network destination — and
//! never performs token, network or write side effects. Structural
//! honesty: this module has no network or token imports, so side
//! effects are impossible by construction rather than by discipline.
//! Entitlement, pricing, qualification and profile conformance are
//! `unknown` until independently verified; the preview never upgrades
//! them.

use serde::Serialize;
use sha2::{Digest, Sha256};
use std::path::Path;

use crate::file_hash::hash_path;
use crate::plan::{CanonicalPlan, PLAN_SCHEMA_VERSION, Parameter};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimestampPreviewError {
    InputUnreadable,
    UnknownProfile,
    InvalidEndpoint,
    CredentialInEndpoint,
}

impl TimestampPreviewError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::InputUnreadable => "input-unreadable",
            Self::UnknownProfile => "unknown-profile",
            Self::InvalidEndpoint => "invalid-tsa-endpoint",
            Self::CredentialInEndpoint => "credential-in-endpoint",
        }
    }
}

/// Profiles the interface recognizes. Recognition is not conformance:
/// `profile_verified` stays `unknown` until a standards conformance
/// suite validates exact output.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum TimestampProfile {
    Basic,
    PadesBT,
    PadesBLT,
    PadesBLTA,
}

impl TimestampProfile {
    fn parse(text: &str) -> Option<Self> {
        match text {
            "basic" => Some(Self::Basic),
            "pades-b-t" => Some(Self::PadesBT),
            "pades-b-lt" => Some(Self::PadesBLT),
            "pades-b-lta" => Some(Self::PadesBLTA),
            _ => None,
        }
    }
    fn as_str(self) -> &'static str {
        match self {
            Self::Basic => "basic",
            Self::PadesBT => "pades-b-t",
            Self::PadesBLT => "pades-b-lt",
            Self::PadesBLTA => "pades-b-lta",
        }
    }
}

#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct TimestampPreview {
    pub input_sha256: String,
    pub profile_requested: String,
    /// Always `unknown` — no independent profile conformance test exists.
    pub profile_verified: String,
    pub tsa_endpoint_host: String,
    pub endpoint_is_loopback: bool,
    /// Entitlement/pricing/qualification — never asserted by a preview.
    pub entitlement: String,
    /// What the execute step would disclose on the wire: a digest, never
    /// the document.
    pub discloses_to_network: String,
    pub executable: bool,
    pub non_executable_reason: Option<String>,
    /// Canonical unsigned plan embedded in the report when executable —
    /// the exact bytes execute would revalidate.
    pub plan_canonical_json: Option<String>,
    pub plan_sha256: Option<String>,
    /// Side-effect attestations — always false for a preview, asserted
    /// in the report rather than implied.
    pub preview_token_access: bool,
    pub preview_network_access: bool,
    pub preview_persistent_write: bool,
}

fn parse_endpoint(url: &str) -> Result<(String, bool), TimestampPreviewError> {
    let rest = url
        .strip_prefix("https://")
        .ok_or(TimestampPreviewError::InvalidEndpoint)?;
    if rest.contains('@') {
        // Credentials never travel inside endpoints, plans or arguments.
        return Err(TimestampPreviewError::CredentialInEndpoint);
    }
    let host = rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("");
    if host.is_empty()
        || host.len() > 253
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(TimestampPreviewError::InvalidEndpoint);
    }
    let loopback = host == "localhost" || host.starts_with("127.") || host == "::1";
    Ok((host.to_string(), loopback))
}

/// Build the offline preview. Reads only the input file's bytes for
/// hashing; performs no other I/O. `output` absent yields a
/// non-executable preview per the spec.
pub fn preview_timestamp(
    input: &Path,
    output: Option<&str>,
    profile: &str,
    tsa_endpoint: &str,
    expires_at_epoch: u32,
) -> Result<(TimestampPreview, Option<CanonicalPlan>), TimestampPreviewError> {
    preview_timestamp_with_authorization(
        input,
        output,
        profile,
        tsa_endpoint,
        expires_at_epoch,
        &[],
    )
}

/// Preview with explicit TSA authorization binding. The fingerprints
/// ride inside the plan: execution may only validate against exactly
/// the authorized set the reviewer saw. Empty authorization is carried
/// as the explicit `unbound` marker — never omitted, because an
/// absence-proof beats an ambiguity. Execute refuses unbound plans
/// rather than silently trusting whatever answers.
pub fn preview_timestamp_with_authorization(
    input: &Path,
    output: Option<&str>,
    profile: &str,
    tsa_endpoint: &str,
    expires_at_epoch: u32,
    authorized_tsas: &[String],
) -> Result<(TimestampPreview, Option<CanonicalPlan>), TimestampPreviewError> {
    let profile = TimestampProfile::parse(profile).ok_or(TimestampPreviewError::UnknownProfile)?;
    let (host, loopback) = parse_endpoint(tsa_endpoint)?;
    let hash = hash_path(input).map_err(|_| TimestampPreviewError::InputUnreadable)?;
    let executable = output.is_some();
    let preview = TimestampPreview {
        input_sha256: hash.sha256.clone(),
        profile_requested: profile.as_str().into(),
        profile_verified: "unknown".into(),
        tsa_endpoint_host: host.clone(),
        endpoint_is_loopback: loopback,
        entitlement: "unknown".into(),
        discloses_to_network: "sha256-digest-and-rfc3161-metadata-only".into(),
        executable,
        non_executable_reason: if executable {
            None
        } else {
            Some("output-required".into())
        },
        plan_canonical_json: None,
        plan_sha256: None,
        preview_token_access: false,
        preview_network_access: false,
        preview_persistent_write: false,
    };
    let plan = output.map(|destination| CanonicalPlan {
        // TSA certificate is unknowable offline — zeros mean unbound,
        // never the input hash masquerading as a certificate.
        certificate_sha256: "0".repeat(64),
        expected_side_effects: vec![
            "audit-record".into(),
            "network-access".into(),
            "read-input".into(),
            "write-output".into(),
        ],
        expires_at_epoch,
        input_identity: input.display().to_string(),
        input_sha256: hash.sha256,
        operation: "timestamp".into(),
        output_identity: destination.into(),
        parameters: {
            // Canonical plans demand strictly-sorted unique parameter
            // names — so the authorization set is ONE space-separated
            // parameter (fingerprints are hex, space-free) and ordering
            // here is contractual, not cosmetic: authorized-tsas <
            // certificate-binding < profile < tsa-endpoint <
            // tsa-endpoint-host.
            let mut parameters = Vec::new();
            if authorized_tsas.is_empty() {
                parameters.push(Parameter {
                    name: "certificate-binding".into(),
                    value: "unbound-offline-preview".into(),
                });
            } else {
                parameters.push(Parameter {
                    name: "authorized-tsas".into(),
                    value: authorized_tsas.join(" ").into(),
                });
            }
            parameters.push(Parameter {
                name: "profile".into(),
                value: profile.as_str().into(),
            });
            // The full endpoint rides in the plan — the host-only
            // form could never reject a changed path or port, and
            // changed-endpoint rejection is an acceptance behavior.
            // Credentials are already impossible: parse_endpoint
            // rejects them before this point.
            parameters.push(Parameter {
                name: "tsa-endpoint".into(),
                value: tsa_endpoint.into(),
            });
            parameters.push(Parameter {
                name: "tsa-endpoint-host".into(),
                value: host,
            });
            parameters
        },
        policy_network: "online".into(),
        policy_trust: "required".into(),
        schema_version: PLAN_SCHEMA_VERSION.into(),
    });
    // Canonicalize through validation so the report carries the exact
    // byte form execute would revalidate, never a re-serialization drift.
    let mut preview = preview;
    if let Some(plan) = &plan {
        let text =
            serde_json::to_string(plan).map_err(|_| TimestampPreviewError::InvalidEndpoint)?;
        if let Ok((canonical, digest)) = CanonicalPlan::validate_text(&text, None) {
            preview.plan_canonical_json = Some(canonical);
            preview.plan_sha256 = Some(digest);
        }
    }
    Ok((preview, plan))
}

/// Hash helper re-exported for tests — exact bytes, hex.
pub fn sha256_hex(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}
