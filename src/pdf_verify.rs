//! Offline byte-range/CMS integrity validation only; certificate trust, revocation,
//! authorization and legal validity are never checked or claimed. Unsupported input is indeterminate.

use std::{mem, path::Path, ptr};

use sha2::{Digest, Sha256};
use windows_sys::Win32::{
    Foundation::GetLastError,
    Security::Cryptography::{
        CRYPT_VERIFY_MESSAGE_PARA, CryptVerifyDetachedMessageSignature, PKCS_7_ASN_ENCODING,
        X509_ASN_ENCODING,
    },
};

use crate::pdf_parse::{
    PdfParseError, PdfParseReport, SignatureFieldReport, parse_bytes, read_path,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PdfVerifyReport {
    pub sha256: String,
    pub byte_length: u64,
    pub document_integrity: &'static str,
    pub online: bool,
    pub signatures: Vec<SignatureVerifyReport>,
    pub endpoints: Vec<DiscoveredEndpoint>,
}

/// A responder URL discovered in certificate extensions during verification.
/// Always untrusted; disclosure never implies contact.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiscoveredEndpoint {
    pub kind: &'static str,
    pub url: String,
    pub policy: &'static str,
    /// Retrieval outcome when online mode attempted evidence fetch:
    /// `fetched`, `skipped-*` or a stable error reason. None when offline.
    pub retrieval: Option<&'static str>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignatureVerifyReport {
    pub field: Option<String>,
    pub integrity: &'static str,
    pub coverage: &'static str,
    pub later_modifications: &'static str,
    pub certificate_path: &'static str,
    pub revocation: &'static str,
    pub reasons: Vec<&'static str>,
}

pub fn verify_path(
    path: &Path,
    anchors: &[Vec<u8>],
    crls: &[Vec<u8>],
    ocsps: &[Vec<u8>],
) -> Result<PdfVerifyReport, PdfParseError> {
    verify_path_with_fetcher(path, anchors, crls, ocsps, None)
}

/// Injected evidence retriever: maps a validated endpoint URL to fetched
/// bytes or a stable rejection reason. The only network capability in
/// verification; offline mode passes None.
pub type EvidenceFetcher<'a> = dyn Fn(&str) -> Result<Vec<u8>, &'static str> + 'a;

/// Verify with optional online evidence retrieval. The fetcher is the only
/// network capability: offline mode passes None and performs zero network
/// activity; production online mode injects the policy-enforcing HTTP client;
/// tests inject recording or harness-backed closures. Retrieved CRL bytes
/// join caller-supplied evidence under the same cryptographic validation.
pub fn verify_path_with_fetcher(
    path: &Path,
    anchors: &[Vec<u8>],
    crls: &[Vec<u8>],
    ocsps: &[Vec<u8>],
    fetcher: Option<&EvidenceFetcher<'_>>,
) -> Result<PdfVerifyReport, PdfParseError> {
    let bytes = read_path(path)?;
    let sha256 = format!("{:x}", Sha256::digest(&bytes));
    let (parsed, _) = parse_bytes(&bytes)?;
    // Online pass: harvest CRL endpoints from certificate extensions and
    // retrieve evidence before evaluation. HTTPS endpoints are disclosed as
    // skipped; parse-rejected endpoints are never attempted.
    let mut outcomes: Vec<(&'static str, String, &'static str)> = Vec::new();
    let mut fetched: Vec<Vec<u8>> = Vec::new();
    // Fetch budget: attacker-controlled certificates can embed many unique
    // URLs; cap attempts so verification stays time- and traffic-bounded.
    let mut attempts = 0u32;
    const MAX_FETCH_ATTEMPTS: u32 = 8;
    if let Some(fetch) = fetcher {
        let mut seen_urls = std::collections::HashSet::new();
        for field in parsed.signature_fields.iter().filter(|field| field.filled) {
            let Some(byte_range) = field.byte_range.as_deref() else {
                continue;
            };
            let Some(ranges) = Ranges::new(bytes.len(), byte_range) else {
                continue;
            };
            let Some(cms) = cms_extract(&bytes, &ranges, field) else {
                continue;
            };
            let Some((signer, embedded)) = crate::certchain::signer_and_certificates(&cms) else {
                continue;
            };
            for certificate in std::iter::once(&signer).chain(embedded.iter()) {
                for discovered in crate::revurls::extract_responder_urls(certificate) {
                    if !seen_urls.insert((discovered.kind, discovered.url.clone())) {
                        continue;
                    }
                    if discovered.kind != "crl" {
                        // OCSP network retrieval needs request construction
                        // (RFC 6960); disclosed but not attempted this slice.
                        outcomes.push((
                            discovered.kind,
                            discovered.url,
                            "skipped-ocsp-unsupported",
                        ));
                        continue;
                    }
                    let outcome = if discovered.endpoint.is_none() {
                        "skipped-url-rejected"
                    } else if discovered.endpoint.as_ref().is_some_and(|e| e.tls) {
                        "skipped-https-unsupported"
                    } else if attempts >= MAX_FETCH_ATTEMPTS {
                        "skipped-fetch-budget-exhausted"
                    } else {
                        attempts += 1;
                        match fetch(&discovered.url) {
                            Ok(bytes) => {
                                fetched.push(bytes);
                                "fetched"
                            }
                            Err(reason) => reason,
                        }
                    };
                    outcomes.push((discovered.kind, discovered.url, outcome));
                }
            }
        }
    }
    let mut all_crls = crls.to_vec();
    all_crls.extend(fetched);
    let crls = all_crls.as_slice();
    let mut endpoints = Vec::new();
    let signatures = if parsed.signature_state == "indeterminate" {
        Vec::new()
    } else {
        parsed
            .signature_fields
            .iter()
            .filter(|field| field.filled)
            .map(|field| verify_signature(&bytes, field, anchors, crls, ocsps, &mut endpoints))
            .collect()
    };
    let mut seen = std::collections::HashSet::new();
    endpoints.retain(|endpoint| seen.insert((endpoint.kind, endpoint.url.clone())));
    for endpoint in &mut endpoints {
        endpoint.retrieval = outcomes
            .iter()
            .find(|(kind, url, _)| *kind == endpoint.kind && *url == endpoint.url)
            .map(|(_, _, outcome)| *outcome);
    }
    endpoints.truncate(64);
    Ok(PdfVerifyReport {
        sha256,
        byte_length: bytes.len() as u64,
        document_integrity: aggregate(&parsed, &signatures),
        online: fetcher.is_some(),
        signatures,
        endpoints,
    })
}

fn aggregate(parsed: &PdfParseReport, signatures: &[SignatureVerifyReport]) -> &'static str {
    if parsed.signature_state == "indeterminate" {
        return "indeterminate";
    }
    if signatures.is_empty() {
        return "unsigned";
    }
    if signatures.iter().any(|signature| {
        signature.integrity == "invalid"
            || signature.coverage == "invalid"
            || signature.later_modifications == "forbidden"
            || signature.certificate_path == "invalid"
            || signature.revocation == "revoked"
    }) {
        return "invalid";
    }
    if signatures.iter().all(|signature| {
        let coverage_ok = signature.coverage == "complete"
            || (signature.coverage == "partial" && signature.later_modifications == "permitted");
        signature.integrity == "valid"
            && coverage_ok
            && matches!(signature.later_modifications, "none" | "permitted")
            && signature.certificate_path == "trusted"
            && signature.revocation == "good"
    }) {
        return "valid";
    }
    "indeterminate"
}

fn verify_signature(
    bytes: &[u8],
    field: &SignatureFieldReport,
    anchors: &[Vec<u8>],
    crls: &[Vec<u8>],
    ocsps: &[Vec<u8>],
    endpoints: &mut Vec<DiscoveredEndpoint>,
) -> SignatureVerifyReport {
    let field_name = field.name.clone();
    let Some(byte_range) = field.byte_range.as_deref() else {
        return report(field_name, "invalid", "invalid", &["byte-range-missing"]);
    };
    let Some(ranges) = Ranges::new(bytes.len(), byte_range) else {
        return report(field_name, "invalid", "invalid", &["byte-range-invalid"]);
    };
    if !matches!(
        field.subfilter.as_deref(),
        Some("adbe.pkcs7.detached" | "ETSI.CAdES.detached")
    ) {
        return report(
            field_name,
            "unsupported",
            ranges.coverage,
            &["subfilter-unsupported"],
        );
    }
    let (integrity, reason) = cms_integrity(bytes, &ranges, field);
    let cms = cms_extract(bytes, &ranges, field);
    let chain = cms
        .as_deref()
        .map(|cms| crate::certchain::evaluate_path(cms, anchors));
    let revocation = cms.as_deref().and_then(|cms| {
        crate::certchain::signer_and_certificates(cms).map(|(signer, embedded)| {
            for certificate in std::iter::once(&signer).chain(embedded.iter()) {
                for discovered in crate::revurls::extract_responder_urls(certificate) {
                    let policy = match (discovered.endpoint.is_some(), discovered.rejection) {
                        (true, _) => "valid-endpoint-untrusted",
                        (_, Some(crate::netpolicy::PolicyRejection::UnsupportedScheme)) => {
                            "rejected-unsupported-scheme"
                        }
                        (_, Some(crate::netpolicy::PolicyRejection::UserinfoPresent)) => {
                            "rejected-userinfo"
                        }
                        (_, Some(crate::netpolicy::PolicyRejection::InvalidPort)) => {
                            "rejected-invalid-port"
                        }
                        (_, Some(crate::netpolicy::PolicyRejection::InvalidHost)) => {
                            "rejected-invalid-host"
                        }
                        (_, _) => "rejected-malformed-url",
                    };
                    endpoints.push(DiscoveredEndpoint {
                        kind: discovered.kind,
                        url: discovered.url,
                        policy,
                        retrieval: None,
                    });
                }
            }
            crate::revocation::evaluate_evidence(&signer, &embedded, crls, ocsps)
        })
    });
    let later = crate::revision::classify_later_modifications(bytes, ranges.second.1);
    let partial = (ranges.coverage == "partial").then_some("coverage-partial");
    let modification = (later == "forbidden").then_some("later-modification-forbidden");
    let unresolved = (later == "unknown").then_some("later-modification-unknown");
    let mut reasons: Vec<&'static str> = [reason, partial, modification, unresolved]
        .into_iter()
        .flatten()
        .collect();
    if let Some(chain) = &chain {
        reasons.extend(chain.reasons.iter().copied());
    }
    if let Some(revocation) = &revocation {
        reasons.extend(revocation.reasons.iter().copied());
    }
    let mut result = report(field_name, integrity, ranges.coverage, &reasons);
    result.later_modifications = later;
    if let Some(chain) = chain {
        result.certificate_path = chain.path;
    }
    if let Some(revocation) = revocation {
        result.revocation = revocation.status;
    }
    result
}

fn report(
    field: Option<String>,
    integrity: &'static str,
    coverage: &'static str,
    reasons: &[&'static str],
) -> SignatureVerifyReport {
    SignatureVerifyReport {
        field,
        integrity,
        coverage,
        later_modifications: "unknown",
        certificate_path: "not_checked",
        revocation: "not_checked",
        reasons: reasons.to_vec(),
    }
}

struct Ranges {
    first: (usize, usize),
    second: (usize, usize),
    coverage: &'static str,
}

impl Ranges {
    fn new(file_len: usize, values: &[u64]) -> Option<Self> {
        let [first_start, first_len, second_start, second_len] = values.try_into().ok()?;
        let first_end = first_start.checked_add(first_len)?;
        let second_end = second_start.checked_add(second_len)?;
        if first_end > second_start || second_end > file_len as u64 {
            return None;
        }
        Some(Self {
            first: (first_start as usize, first_end as usize),
            second: (second_start as usize, second_end as usize),
            coverage: if first_start == 0 && second_end == file_len as u64 {
                "complete"
            } else {
                "partial"
            },
        })
    }
}

fn cms_extract(bytes: &[u8], ranges: &Ranges, field: &SignatureFieldReport) -> Option<Vec<u8>> {
    let gap = &bytes[ranges.first.1..ranges.second.0];
    let padded = decode_hex_string(gap)?;
    if field.contents.as_deref() != Some(padded.as_slice()) {
        return None;
    }
    der_prefix(&padded).map(|prefix| prefix.to_vec())
}

fn cms_integrity(
    bytes: &[u8],
    ranges: &Ranges,
    field: &SignatureFieldReport,
) -> (&'static str, Option<&'static str>) {
    let mismatch = ("invalid", Some("signature-or-digest-mismatch"));
    let unsupported = ("unsupported", Some("cms-or-algorithm-unsupported"));
    let Some(cms) = cms_extract(bytes, ranges, field) else {
        return mismatch;
    };
    let cms = cms.as_slice();
    let first = &bytes[ranges.first.0..ranges.first.1];
    let second = &bytes[ranges.second.0..ranges.second.1];
    // The first CMS signer signs the whole content, so its successful
    // verification proves byte-range integrity regardless of signer count.
    // Error literals: CRYPT_E_HASH_VALUE, NTE_BAD_SIGNATURE, STATUS_INVALID_SIGNATURE.
    match crypt_verify(cms, first, second) {
        Ok(()) => ("valid", None),
        Err(0x8009_1007 | 0x8009_0006 | 0xC000_A000) => mismatch,
        Err(_) => unsupported,
    }
}

fn decode_hex_string(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() < 2 || raw[0] != b'<' || raw[raw.len() - 1] != b'>' {
        return None;
    }
    let hex: Vec<u8> = raw[1..raw.len() - 1]
        .iter()
        .filter(|byte| !byte.is_ascii_whitespace())
        .copied()
        .collect();
    if !hex.len().is_multiple_of(2) || !hex.iter().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|index| {
            let pair = std::str::from_utf8(&hex[index..index + 2]).ok()?;
            u8::from_str_radix(pair, 16).ok()
        })
        .collect()
}

fn der_prefix(bytes: &[u8]) -> Option<&[u8]> {
    if bytes.len() < 2 || bytes[0] != 0x30 {
        return None;
    }
    let (length, header) = if bytes[1] & 0x80 == 0 {
        (usize::from(bytes[1]), 2)
    } else {
        let count = usize::from(bytes[1] & 0x7f);
        if count == 0 || count > mem::size_of::<usize>() || bytes.len() < 2 + count {
            return None;
        }
        let mut length = 0usize;
        for byte in &bytes[2..2 + count] {
            length = length.checked_shl(8)? | usize::from(*byte);
        }
        if length < 128 {
            return None;
        }
        (length, 2 + count)
    };
    let end = header.checked_add(length)?;
    if end > bytes.len() || bytes[end..].iter().any(|byte| *byte != 0) {
        return None;
    }
    Some(&bytes[..end])
}

fn crypt_verify(cms: &[u8], first: &[u8], second: &[u8]) -> Result<(), u32> {
    let Ok(cms_len) = u32::try_from(cms.len()) else {
        return Err(0);
    };
    let parameters = CRYPT_VERIFY_MESSAGE_PARA {
        cbSize: mem::size_of::<CRYPT_VERIFY_MESSAGE_PARA>() as u32,
        dwMsgAndCertEncodingType: X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
        ..Default::default()
    };
    let buffers = [first.as_ptr(), second.as_ptr()];
    let lengths = [first.len() as u32, second.len() as u32];
    let verified = unsafe {
        CryptVerifyDetachedMessageSignature(
            &raw const parameters,
            0,
            cms.as_ptr(),
            cms_len,
            2,
            buffers.as_ptr(),
            lengths.as_ptr(),
            ptr::null_mut(),
        )
    };
    if verified == 0 {
        Err(unsafe { GetLastError() })
    } else {
        Ok(())
    }
}
