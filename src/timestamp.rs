//! RFC 3161 timestamp core machinery: request encoding and response
//! structure validation. The request is small enough to hand-encode
//! in DER; the response is validated structurally — status, imprint
//! binding and nonce binding — because those checks defeat response
//! substitution and cross-request confusion independent of the TSA
//! signature. Cryptographic verification of the TSA signature itself
//! rides in the follow-on slice through the platform CMS machinery;
//! this module never claims it. Network use is never implicit: this
//! module only encodes and validates bytes, never transmits them.

use sha2::Digest as _;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimestampError {
    /// Response is not parseable as a TimeStampResp structure.
    MalformedResponse,
    /// TSA reported refusal — the status is neither granted nor
    /// granted-with-modifications. A refused response is never an
    /// untimestamped success.
    TsaRefused,
    /// The TSTInfo imprint does not match the request's digest —
    /// a substituted or confused response never validates.
    ImprintMismatch,
    /// The response nonce does not match the request nonce.
    NonceMismatch,
    /// The response carries no token where one is required.
    TokenAbsent,
    /// The token is not a parseable verifiable CMS structure.
    TokenMalformed,
    /// The TSA signature over the TSTInfo does not validate
    /// cryptographically. This is distinct from trust: a valid
    /// signature proves integrity only, never that the TSA is
    /// trusted or its certificate current — that separation is the
    /// spec's explicit vocabulary.
    SignatureInvalid,
}

impl TimestampError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::MalformedResponse => "timestamp-response-malformed",
            Self::TsaRefused => "timestamp-tsa-refused-never-silent",
            Self::ImprintMismatch => "timestamp-imprint-mismatch-substitution-refused",
            Self::NonceMismatch => "timestamp-nonce-mismatch-substitution-refused",
            Self::TokenAbsent => "timestamp-token-absent",
            Self::TokenMalformed => "timestamp-token-malformed",
            Self::SignatureInvalid => "timestamp-signature-invalid-integrity-only",
        }
    }
}

// --- Minimal DER writer --------------------------------------------------

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len < 0x100 {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, len as u8]
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&der_len(content.len()));
    out.extend_from_slice(content);
    out
}

fn der_sequence(parts: &[&[u8]]) -> Vec<u8> {
    let content: Vec<u8> = parts.concat();
    der_tlv(0x30, &content)
}

fn der_integer(value: u64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let significant = bytes
        .iter()
        .skip_while(|byte| **byte == 0)
        .copied()
        .collect::<Vec<u8>>();
    let significant = if significant.is_empty() { vec![0] } else { significant };
    // Positive sign bit: pad when the leading bit is set.
    let content = if significant[0] & 0x80 != 0 {
        let mut padded = vec![0u8];
        padded.extend_from_slice(&significant);
        padded
    } else {
        significant
    };
    der_tlv(0x02, &content)
}

fn der_oid(oid: &[u8]) -> Vec<u8> {
    der_tlv(0x06, oid)
}

/// SHA-256 algorithm identifier with NULL parameters — the encoding
/// third-party TSAs most commonly emit and accept.
fn sha256_algorithm_identifier() -> Vec<u8> {
    // 2.16.840.1.101.3.4.2.1 in DER body form.
    let oid_body = [
        0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
    ];
    let null = der_tlv(0x05, &[]);
    der_sequence(&[&der_oid(&oid_body), &null])
}

/// Build a TimeStampReq for a SHA-256 digest with a caller-chosen
/// nonce. The nonce defeats response replay across requests and is
/// mandatory in this implementation — a nonceless request is never
/// emitted because it cannot bind a response to its request.
pub fn build_request(digest_sha256: &[u8], nonce: u64) -> Vec<u8> {
    assert_eq!(digest_sha256.len(), 32, "sha-256 imprints are 32 bytes");
    let imprint = der_sequence(&[
        &sha256_algorithm_identifier(),
        &der_tlv(0x04, digest_sha256),
    ]);
    let boolean_true = der_tlv(0x01, &[0xff]);
    der_sequence(&[
        &der_integer(1),
        &imprint,
        &der_integer(nonce),
        &boolean_true,
    ])
}

/// Convenience: digest arbitrary content and build the request.
pub fn build_request_for_content(content: &[u8], nonce: u64) -> Vec<u8> {
    let digest = sha2::Sha256::digest(content);
    build_request(&digest, nonce)
}

// --- Minimal DER walker for validation -----------------------------------

/// One parsed TLV node; children are not expanded eagerly because the
/// walker descends only where validation needs to go.
struct Tlv<'a> {
    tag: u8,
    content: &'a [u8],
    rest: &'a [u8],
}

fn parse_tlv(der: &[u8]) -> Option<Tlv<'_>> {
    if der.len() < 2 {
        return None;
    }
    let tag = der[0];
    let (len, header) = if der[1] & 0x80 == 0 {
        (der[1] as usize, 2)
    } else {
        let count = (der[1] & 0x7f) as usize;
        if count == 0 || count > 2 || der.len() < 2 + count {
            return None;
        }
        let mut len = 0usize;
        for index in 0..count {
            len = (len << 8) | der[2 + index] as usize;
        }
        (len, 2 + count)
    };
    if der.len() < header + len {
        return None;
    }
    Some(Tlv {
        tag,
        content: &der[header..header + len],
        rest: &der[header + len..],
    })
}

fn parse_integer(content: &[u8]) -> Option<u64> {
    if content.is_empty() || content.len() > 9 {
        return None;
    }
    let mut value = 0u64;
    for byte in content {
        value = (value << 8) | u64::from(*byte);
    }
    Some(value)
}

/// The structural facts validation binds against, extracted from a
/// TimeStampResp and its embedded TSTInfo bytes. The TSTInfo is
/// located inside the token's encapsulated content by the caller —
/// this module treats it as opaque DER to walk.
pub struct ResponseFacts {
    pub status: u64,
    pub token_present: bool,
    pub imprint_digest: Option<Vec<u8>>,
    pub nonce: Option<u64>,
}

/// Extract the raw DER bytes of the timestamp token — the second
/// element of the response SEQUENCE — for cryptographic verification.
pub fn extract_token_der(response_der: &[u8]) -> Result<Vec<u8>, TimestampError> {
    let top = parse_tlv(response_der).ok_or(TimestampError::MalformedResponse)?;
    if top.tag != 0x30 {
        return Err(TimestampError::MalformedResponse);
    }
    let status_seq = parse_tlv(top.content).ok_or(TimestampError::MalformedResponse)?;
    if status_seq.rest.is_empty() {
        return Err(TimestampError::TokenAbsent);
    }
    let token_start = status_seq.rest;
    let token = parse_tlv(token_start).ok_or(TimestampError::MalformedResponse)?;
    let consumed = token_start.len() - token.rest.len();
    Ok(token_start[..consumed].to_vec())
}

/// Parse a TimeStampResp structure: SEQUENCE { status SEQUENCE {
/// INTEGER }, timeStampToken [0]... OPTIONAL }. The token itself is
/// a CMS ContentInfo whose verification is a separate concern.
pub fn parse_response(der: &[u8]) -> Result<ResponseFacts, TimestampError> {
    let top = parse_tlv(der).ok_or(TimestampError::MalformedResponse)?;
    if top.tag != 0x30 {
        return Err(TimestampError::MalformedResponse);
    }
    let status_seq = parse_tlv(top.content).ok_or(TimestampError::MalformedResponse)?;
    if status_seq.tag != 0x30 {
        return Err(TimestampError::MalformedResponse);
    }
    let status_int = parse_tlv(status_seq.content).ok_or(TimestampError::MalformedResponse)?;
    if status_int.tag != 0x02 {
        return Err(TimestampError::MalformedResponse);
    }
    let status = parse_integer(status_int.content).ok_or(TimestampError::MalformedResponse)?;
    Ok(ResponseFacts {
        status,
        token_present: !status_seq.rest.is_empty(),
        imprint_digest: None,
        nonce: None,
    })
}

/// Extract the imprint digest and nonce from TSTInfo DER. TSTInfo
/// layout: SEQUENCE { version INTEGER, policy OID, messageImprint
/// SEQUENCE { algid SEQUENCE, digest OCTET STRING }, serialNumber
/// INTEGER, genTime, ..., nonce INTEGER OPTIONAL }.
pub fn parse_tstinfo(der: &[u8]) -> Result<(Vec<u8>, Option<u64>), TimestampError> {
    let top = parse_tlv(der).ok_or(TimestampError::MalformedResponse)?;
    if top.tag != 0x30 {
        return Err(TimestampError::MalformedResponse);
    }
    let version = parse_tlv(top.content).ok_or(TimestampError::MalformedResponse)?;
    let policy = parse_tlv(version.rest).ok_or(TimestampError::MalformedResponse)?;
    let imprint_seq = parse_tlv(policy.rest).ok_or(TimestampError::MalformedResponse)?;
    if imprint_seq.tag != 0x30 {
        return Err(TimestampError::MalformedResponse);
    }
    let algid = parse_tlv(imprint_seq.content).ok_or(TimestampError::MalformedResponse)?;
    let digest_tlv = parse_tlv(algid.rest).ok_or(TimestampError::MalformedResponse)?;
    if digest_tlv.tag != 0x04 {
        return Err(TimestampError::MalformedResponse);
    }
    let digest = digest_tlv.content.to_vec();
    // Layout after the imprint: serialNumber INTEGER, genTime
    // GeneralizedTime (0x18), then optionals. The nonce is an INTEGER
    // appearing strictly after genTime — the serial number must never
    // be mistaken for it.
    let mut cursor = imprint_seq.rest;
    let mut passed_gentime = false;
    let mut nonce = None;
    while let Some(node) = parse_tlv(cursor) {
        if node.tag == 0x18 {
            passed_gentime = true;
        } else if node.tag == 0x02 && passed_gentime && nonce.is_none() {
            nonce = parse_integer(node.content);
        }
        cursor = node.rest;
        if cursor.is_empty() {
            break;
        }
    }
    Ok((digest, nonce))
}

/// Validate a response against the request's digest and nonce.
/// granted (0) and granted-with-modifications (1) are the only
/// acceptable statuses; anything else is an explicit TSA refusal.
pub fn validate_response(
    response_der: &[u8],
    tstinfo_der: Option<&[u8]>,
    expected_digest: &[u8],
    expected_nonce: u64,
) -> Result<(), TimestampError> {
    let facts = parse_response(response_der)?;
    if facts.status > 1 {
        return Err(TimestampError::TsaRefused);
    }
    if facts.status <= 1 && !facts.token_present {
        return Err(TimestampError::TokenAbsent);
    }
    if let Some(tstinfo) = tstinfo_der {
        let (digest, nonce) = parse_tstinfo(tstinfo)?;
        if digest != expected_digest {
            return Err(TimestampError::ImprintMismatch);
        }
        if nonce != Some(expected_nonce) {
            return Err(TimestampError::NonceMismatch);
        }
    }
    Ok(())
}

/// Verify the CMS signature of a timestamp token through the Windows
/// platform and extract its encapsulated content — the TSTInfo. The
/// verification is cert-explicit in effect: the signer certificate
/// rides inside the message, so signature validation needs no store
/// lookup. CRITICAL honesty boundary: this proves cryptographic
/// integrity of the TSA signature only. It says nothing about TSA
/// certificate trust, chain validity or revocation — the spec
/// distinguishes those explicitly, and callers must never present a
/// verified signature as a trusted timestamp.
#[cfg(windows)]
pub fn verify_token_signature(token_der: &[u8]) -> Result<Vec<u8>, TimestampError> {
    use std::ptr;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_VERIFY_MESSAGE_PARA, CryptVerifyMessageSignature, PKCS_7_ASN_ENCODING,
        X509_ASN_ENCODING,
    };
    let parameters = CRYPT_VERIFY_MESSAGE_PARA {
        cbSize: std::mem::size_of::<CRYPT_VERIFY_MESSAGE_PARA>() as u32,
        dwMsgAndCertEncodingType: X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
        ..Default::default()
    };
    // Size query for the decoded content first.
    let mut size = 0u32;
    let sized = unsafe {
        CryptVerifyMessageSignature(
            &raw const parameters,
            0,
            token_der.as_ptr(),
            token_der.len() as u32,
            ptr::null_mut(),
            &mut size,
            ptr::null_mut(),
        )
    };
    if sized == 0 || size == 0 {
        return Err(TimestampError::SignatureInvalid);
    }
    let mut content = vec![0u8; size as usize];
    let verified = unsafe {
        CryptVerifyMessageSignature(
            &raw const parameters,
            0,
            token_der.as_ptr(),
            token_der.len() as u32,
            content.as_mut_ptr(),
            &mut size,
            ptr::null_mut(),
        )
    };
    if verified == 0 {
        return Err(TimestampError::SignatureInvalid);
    }
    content.truncate(size as usize);
    Ok(content)
}

/// The complete cryptographic validation path for a timestamp
/// response: parse structure, extract the token, verify the TSA
/// signature over the TSTInfo through platform machinery, then bind
/// imprint and nonce against the original request. Every failure
/// class is distinct — a valid binding over an invalid signature is
/// never accepted because verification runs first.
#[cfg(windows)]
pub fn validate_token_cryptographically(
    response_der: &[u8],
    expected_digest: &[u8],
    expected_nonce: u64,
) -> Result<(), TimestampError> {
    let facts = parse_response(response_der)?;
    if facts.status > 1 {
        return Err(TimestampError::TsaRefused);
    }
    let token_der = extract_token_der(response_der)?;
    if token_der.len() < 8 {
        return Err(TimestampError::TokenMalformed);
    }
    let tstinfo = verify_token_signature(&token_der)?;
    validate_response(response_der, Some(&tstinfo), expected_digest, expected_nonce)
}
