//! Acceptance evidence for the RFC 3161 core: synthetic TSA round-trip
//! and substitution refusal. The responder is in-process and synthetic
//! — no network, no real TSA — consistent with the contract that
//! network use is never implicit. Cryptographic TSA-signature
//! verification is honestly deferred to the follow-on slice; this
//! evidence covers exactly what this slice claims: structural
//! validation and the bindings that defeat substitution.

#![cfg(windows)]

use signet::cms_sign::SyntheticSigner;
use signet::timestamp::{
    TimestampError, build_request_for_content, parse_response, parse_tstinfo, validate_response,
    validate_token_cryptographically,
};

// Test-local DER helpers mirroring the implementation encoding.
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if content.len() < 0x80 {
        out.push(content.len() as u8);
    } else if content.len() < 0x100 {
        out.push(0x81);
        out.push(content.len() as u8);
    } else {
        // CMS tokens are kilobyte-scale — two-byte length form.
        out.push(0x82);
        out.push((content.len() >> 8) as u8);
        out.push(content.len() as u8);
    }
    out.extend_from_slice(content);
    out
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

fn integer(value: u64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let significant: Vec<u8> = bytes.iter().skip_while(|b| **b == 0).copied().collect();
    let significant = if significant.is_empty() { vec![0] } else { significant };
    let content = if significant[0] & 0x80 != 0 {
        let mut padded = vec![0u8];
        padded.extend_from_slice(&significant);
        padded
    } else {
        significant
    };
    tlv(0x02, &content)
}

fn sha256_alg() -> Vec<u8> {
    let oid = tlv(0x06, &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]);
    seq(&[&oid, &tlv(0x05, &[])])
}

/// Build a synthetic TSTInfo carrying the given imprint and nonce.
fn synthetic_tstinfo(digest: &[u8], serial: u64, nonce: Option<u64>) -> Vec<u8> {
    let imprint = seq(&[&sha256_alg(), &tlv(0x04, digest)]);
    let gentime = tlv(0x18, b"20250101000000Z");
    let mut parts: Vec<Vec<u8>> = vec![
        integer(1),
        tlv(0x06, &[0x55, 0x1d, 0x77]), // synthetic policy oid
        imprint,
        integer(serial),
        gentime,
    ];
    if let Some(nonce) = nonce {
        parts.push(integer(nonce));
    }
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    seq(&refs)
}

/// Build a synthetic TimeStampResp: status plus a token placeholder.
fn synthetic_response(status: u64, with_token: bool) -> Vec<u8> {
    let status_seq = seq(&[&integer(status)]);
    let mut parts: Vec<Vec<u8>> = vec![status_seq];
    if with_token {
        // A real token is a CMS ContentInfo; slice A only needs its
        // presence structurally, so a minimal SEQUENCE stands in.
        parts.push(seq(&[&tlv(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x04])]));
    }
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    seq(&refs)
}

#[test]
fn request_response_round_trip_binds_imprint_and_nonce() {
    use sha2::Digest as _;
    let content = b"synthetic document bytes";
    let digest = sha2::Sha256::digest(content);
    let nonce = 42u64;
    let request = build_request_for_content(content, nonce);
    // The request is a parseable SEQUENCE containing the imprint.
    assert_eq!(request[0], 0x30, "the request is DER SEQUENCE-encoded");
    assert!(
        request.windows(32).any(|w| w == digest.as_slice()),
        "the exact digest rides inside the request"
    );
    // The responder echoes the imprint and nonce into the TSTInfo.
    let tstinfo = synthetic_tstinfo(&digest, 9001, Some(nonce));
    let response = synthetic_response(0, true);
    validate_response(&response, Some(&tstinfo), &digest, nonce)
        .expect("a correctly bound response validates");
    let (parsed_digest, parsed_nonce) = parse_tstinfo(&tstinfo).unwrap();
    assert_eq!(parsed_digest, digest.as_slice());
    assert_eq!(
        parsed_nonce,
        Some(nonce),
        "the nonce parses distinctly from the serial number 9001"
    );
}

#[test]
fn substitution_and_refusal_never_validate() {
    let digest = [7u8; 32];
    let nonce = 77u64;
    let response = synthetic_response(0, true);
    // Imprint substitution: response bound to a different digest.
    let wrong_digest = [8u8; 32];
    let substituted = synthetic_tstinfo(&wrong_digest, 1, Some(nonce));
    assert_eq!(
        validate_response(&response, Some(&substituted), &digest, nonce).err(),
        Some(TimestampError::ImprintMismatch),
        "a substituted imprint never validates"
    );
    // Nonce confusion: a response replayed across requests.
    let wrong_nonce = synthetic_tstinfo(&digest, 1, Some(nonce + 1));
    assert_eq!(
        validate_response(&response, Some(&wrong_nonce), &digest, nonce).err(),
        Some(TimestampError::NonceMismatch),
        "a cross-request replay never validates"
    );
    // TSA refusal is never an untimestamped success.
    let refused = synthetic_response(2, false);
    assert_eq!(
        validate_response(&refused, None, &digest, nonce).err(),
        Some(TimestampError::TsaRefused),
        "refusal statuses reject explicitly"
    );
    // Granted without a token is malformed success — reject.
    let empty = synthetic_response(0, false);
    assert_eq!(
        validate_response(&empty, None, &digest, nonce).err(),
        Some(TimestampError::TokenAbsent),
        "a granted response with no token never validates"
    );
    // Malformed bytes never parse as valid.
    assert_eq!(
        parse_response(b"not der at all").err(),
        Some(TimestampError::MalformedResponse)
    );
}

/// Build a response wrapping a REAL CMS token: the synthetic TSA
/// signs the TSTInfo encapsulated through the same platform signing
/// production tokens use. This is the honest end-to-end shape.
fn response_with_real_token(status: u64, tstinfo: &[u8], signer: &SyntheticSigner) -> Vec<u8> {
    let token = signer.sign_encapsulated(&[tstinfo]).expect("synthetic TSA signs");
    let status_seq = seq(&[&integer(status)]);
    let refs: Vec<&[u8]> = vec![&status_seq, &token];
    seq(&refs)
}

#[test]
fn cryptographic_validation_accepts_genuine_and_refuses_tampered() {
    use sha2::Digest as _;
    let tsa = SyntheticSigner::generate().expect("synthetic TSA keypair");
    let content = b"document being timestamped";
    let digest = sha2::Sha256::digest(content);
    let nonce = 31415u64;
    let tstinfo = synthetic_tstinfo(&digest, 1, Some(nonce));
    let response = response_with_real_token(0, &tstinfo, &tsa);

    validate_token_cryptographically(&response, &digest, nonce).expect(
        "genuine synthetic TSA response validates cryptographically:          signature verifies through platform machinery AND imprint/nonce bind",
    );

    // Tampering: flip one TSTInfo byte inside the response — the CMS
    // signature must fail before any binding is even evaluated.
    let mut tampered = response.clone();
    let needle = tstinfo[10];
    let position = tampered
        .iter()
        .position(|byte| *byte == needle)
        .expect("tstinfo byte present in token");
    tampered[position] ^= 0xff;
    let outcome = validate_token_cryptographically(&tampered, &digest, nonce);
    assert!(
        matches!(
            outcome,
            Err(TimestampError::SignatureInvalid) | Err(TimestampError::MalformedResponse)
        ),
        "tampered content fails cryptographically, never silently: {outcome:?}"
    );

    // Substitution: a validly-signed token over the WRONG digest —
    // signature verifies but the binding refuses. Distinct failure
    // class proving binding runs after verification, not instead.
    let wrong_digest = [9u8; 32];
    let foreign_tstinfo = synthetic_tstinfo(&wrong_digest, 2, Some(nonce));
    let foreign = response_with_real_token(0, &foreign_tstinfo, &tsa);
    assert_eq!(
        validate_token_cryptographically(&foreign, &digest, nonce).err(),
        Some(TimestampError::ImprintMismatch),
        "a validly-signed but foreign imprint refuses at the binding layer"
    );
}
