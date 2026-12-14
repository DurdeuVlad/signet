//! B-LTA evaluation: whether a document may carry an archival-timestamp
//! success claim. The rule is strict layering — every layer must pass
//! and the absence, staleness or invalidity of any one prevents the
//! claim entirely. Ordering matters: the archival timestamp must come
//! AFTER the evidence revision, because a timestamp before evidence
//! cannot archive it. Position is decided by byte order of the
//! revisions, the actual layout property rather than assertion.
//!
//! Honest scope: this evaluates the mechanical evidence layers. It is
//! NOT a pades-b-lta conformance certification — no independent
//! conformance suite exists, and the profile label stays unclaimed
//! per the slice-03 spec regardless of what passes here.

#![cfg(windows)]

use serde::Serialize;

#[derive(Clone, Debug, Serialize)]
pub struct LtaVerdict {
    /// True ONLY when every layer passes — the success claim is the
    /// conjunction, never any subset.
    pub lta_success_claim: bool,
    pub has_signature_evidence: bool,
    pub has_dss: bool,
    pub has_document_timestamp: bool,
    pub timestamp_after_evidence: bool,
    pub reasons: Vec<&'static str>,
}

fn find_once(bytes: &[u8], needle: &[u8]) -> Option<usize> {
    bytes
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Evaluate the archival layers of a document. `evidence_valid` and
/// `timestamp_valid` are supplied by the caller's cryptographic
/// validation — this function never substitutes structural presence
/// for cryptographic truth; it composes the caller's proofs with the
/// ordering and presence rules.
pub fn evaluate_lta(
    document: &[u8],
    evidence_valid: bool,
    timestamp_valid: bool,
) -> LtaVerdict {
    let has_dss = find_once(document, b"/DSS").is_some();
    let timestamp_pos = find_once(document, b"/DocTimeStamp");
    let has_document_timestamp = timestamp_pos.is_some();
    // Ordering: the DSS dictionary must be introduced in an earlier
    // revision than the document timestamp. Byte position is the real
    // layout property — incremental revisions append monotonically.
    let dss_pos = find_once(document, b"/Type /DSS");
    let timestamp_after_evidence = match (dss_pos, timestamp_pos) {
        (Some(dss), Some(ts)) => ts > dss,
        _ => false,
    };
    let mut reasons = Vec::new();
    if !has_dss {
        reasons.push("lta-evidence-missing");
    }
    if !has_document_timestamp {
        reasons.push("lta-archival-timestamp-missing");
    }
    if has_dss && has_document_timestamp && !timestamp_after_evidence {
        reasons.push("lta-timestamp-precedes-evidence");
    }
    if !evidence_valid {
        reasons.push("lta-evidence-invalid-or-unvalidated");
    }
    if !timestamp_valid {
        reasons.push("lta-timestamp-invalid-or-unvalidated");
    }
    let success = has_dss
        && has_document_timestamp
        && timestamp_after_evidence
        && evidence_valid
        && timestamp_valid;
    LtaVerdict {
        lta_success_claim: success,
        has_signature_evidence: evidence_valid,
        has_dss,
        has_document_timestamp,
        timestamp_after_evidence,
        reasons,
    }
}
