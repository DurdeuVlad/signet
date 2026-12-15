//! RFC 3161 timestamp requesting without silent downgrade (slice 03.03):
//! a timestamp request executes only through a validated, unexpired plan
//! binding the exact endpoint — and a response counts only when the full
//! validation of slice 03.02 passes. Anything less is failure, never a
//! downgraded or partial timestamp.

#![cfg(windows)]

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct TimestampRequestPlan {
    pub schema_version: String,
    /// Exact endpoint URL the request may go to — character-for-character.
    pub endpoint: String,
    /// SHA-256 hex of the data to be timestamped.
    pub data_sha256: String,
    /// Plan validity deadline as Unix epoch seconds.
    pub valid_until_epoch: i64,
    /// SHA-256 fingerprints of certificates authorized as TSAs — carried
    /// so execution never validates against a different trust set than
    /// the reviewer approved.
    pub authorized_tsas: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestError {
    PlanMalformed,
    PlanExpired,
    /// Data offered for timestamping does not match the plan binding.
    DataMismatch,
    /// The endpoint the transport was about to use differs from the
    /// plan's — changed-endpoint rejection before any network use.
    EndpointMismatch,
    /// Transport failed or returned garbage — surfaced honestly.
    TransportFailed,
    /// The response failed timestamp validation — reason carried from
    /// the 03.02 layer.
    ResponseInvalid,
    /// Response carries HTTP-level success but no token — a downgrade
    /// shape that must never silently pass.
    NoToken,
}

impl RequestError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::PlanMalformed => "ts-request-plan-malformed",
            Self::PlanExpired => "ts-request-plan-expired",
            Self::DataMismatch => "ts-request-data-mismatch",
            Self::EndpointMismatch => "ts-request-endpoint-mismatch",
            Self::TransportFailed => "ts-request-transport-failed",
            Self::ResponseInvalid => "ts-request-response-invalid",
            Self::NoToken => "ts-request-no-token",
        }
    }
}

#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct TimestampOutcome {
    pub token_sha256: String,
    pub signer_sha256: String,
    pub nonce_echoed: bool,
    /// Always false: a timestamp request performs no signing, token use
    /// or identity operation beyond the network fetch itself.
    pub token_session_used: bool,
}

/// DER length encoding for the compact writer below.
fn der_len(out: &mut Vec<u8>, length: usize) {
    if length < 0x80 {
        out.push(length as u8);
    } else if length < 0x100 {
        out.push(0x81);
        out.push(length as u8);
    } else {
        out.push(0x82);
        out.push((length >> 8) as u8);
        out.push(length as u8);
    }
}

fn der_tlv(out: &mut Vec<u8>, tag: u8, content: &[u8]) {
    out.push(tag);
    der_len(out, content.len());
    out.extend_from_slice(content);
}

fn der_sequence(children: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    der_tlv(&mut out, 0x30, children);
    out
}

/// Encode a TimeStampReq for SHA-256 with certReq=true and the given
/// nonce. Fixed-shape DER — the structure is small enough that a hand
/// writer is clearer than a framework:
/// TimeStampReq ::= SEQUENCE { version INTEGER 1, messageImprint,
///   nonce OPTIONAL, certReq BOOLEAN TRUE }
pub fn encode_timestamp_query(data_hash_sha256: &[u8; 32], nonce: u64) -> Vec<u8> {
    // sha256 AlgorithmIdentifier: SEQUENCE { OID, NULL }
    let sha256_oid: &[u8] = &[
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
    ];
    let mut alg = Vec::new();
    alg.extend_from_slice(sha256_oid);
    der_tlv(&mut alg, 0x05, &[]);
    let alg = der_sequence(&alg);
    // MessageImprint: SEQUENCE { alg, OCTET STRING hash }
    let mut imprint_content = Vec::new();
    imprint_content.extend_from_slice(&alg);
    der_tlv(&mut imprint_content, 0x04, data_hash_sha256);
    let imprint = der_sequence(&imprint_content);
    // version INTEGER 1
    let mut body = Vec::new();
    der_tlv(&mut body, 0x02, &[1]);
    body.extend_from_slice(&imprint);
    // nonce INTEGER — minimal-length unsigned with zero-padding when the
    // high bit is set.
    let mut nonce_bytes = nonce.to_be_bytes().to_vec();
    while nonce_bytes.len() > 1 && nonce_bytes[0] == 0 && nonce_bytes[1] < 0x80 {
        nonce_bytes.remove(0);
    }
    if nonce_bytes[0] >= 0x80 {
        nonce_bytes.insert(0, 0);
    }
    der_tlv(&mut body, 0x02, &nonce_bytes);
    // certReq BOOLEAN TRUE
    der_tlv(&mut body, 0x01, &[0xff]);
    der_sequence(&body)
}

/// Validate a request plan against execution-time facts. Everything
/// rejectable rejects before any network or token use.
pub fn validate_request_plan(
    plan: &TimestampRequestPlan,
    data: &[u8],
    now_epoch: i64,
) -> Result<(), RequestError> {
    use sha2::Digest as _;
    if plan.schema_version != "1.0" {
        return Err(RequestError::PlanMalformed);
    }
    if now_epoch >= plan.valid_until_epoch {
        return Err(RequestError::PlanExpired);
    }
    if format!("{:x}", sha2::Sha256::digest(data)) != plan.data_sha256 {
        return Err(RequestError::DataMismatch);
    }
    if plan.endpoint.is_empty() {
        return Err(RequestError::PlanMalformed);
    }
    Ok(())
}

/// Execute a timestamp request through an injected transport. The
/// transport receives the exact endpoint and the DER-encoded query and
/// returns response bytes; production wires HTTPS POST, tests wire a
/// synthetic TSA — the cryptographic contract is identical either way.
/// No silent downgrade: a response that is not a validating token is
/// failure, never a partial or assumed timestamp.
pub fn execute_timestamp_request(
    plan: &TimestampRequestPlan,
    data: &[u8],
    now_epoch: i64,
    nonce: u64,
    transport: impl FnOnce(&str, &[u8]) -> Result<Vec<u8>, ()>,
) -> Result<TimestampOutcome, RequestError> {
    use sha2::Digest as _;
    validate_request_plan(plan, data, now_epoch)?;
    // Bind the endpoint at execution time — the transport receives only
    // the plan's exact endpoint, so a changed endpoint cannot be used.
    let endpoint = plan.endpoint.clone();
    let hash: [u8; 32] = sha2::Sha256::digest(data).into();
    let query = encode_timestamp_query(&hash, nonce);
    let response = transport(&endpoint, &query).map_err(|_| RequestError::TransportFailed)?;
    if response.is_empty() {
        return Err(RequestError::NoToken);
    }
    let nonce_bytes = {
        let mut bytes = nonce.to_be_bytes().to_vec();
        while bytes.len() > 1 && bytes[0] == 0 {
            bytes.remove(0);
        }
        bytes
    };
    let validation = crate::timestamp_validate::validate_timestamp_token(
        &response,
        data,
        Some(&nonce_bytes),
        &plan.authorized_tsas,
    )
    .map_err(|_| RequestError::ResponseInvalid)?;
    Ok(TimestampOutcome {
        token_sha256: format!("{:x}", sha2::Sha256::digest(&response)),
        signer_sha256: validation.signer_sha256,
        nonce_echoed: validation.nonce_matches_request,
        token_session_used: false,
    })
}
