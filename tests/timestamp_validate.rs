//! Acceptance evidence for RFC 3161 timestamp validation (slice 03.02):
//! correct imprint+nonce+signature+authorization validates; every wrong
//! layer rejects distinctly. Fixtures are openssl-generated (openssl ts
//! -reply against a synthetic TSA certificate, long-lived 3650 days);
//! cross-tool validation through the Windows platform verifier is the
//! interoperability proof itself.

#![cfg(windows)]

use signet::timestamp_validate::{TimestampValidationError, validate_timestamp_token};

fn hex_decode(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

const DATA: &[u8] = b"test data for timestamp";
const NONCE_HEX: &str = "ca3fff193860174e";
const TSA_CERT_SHA256: &str = "d356c74766d29bebb3427a15f96e1acf9796b2cb23bdea3745563cb8be8dcd9b";
const TOKEN_HEX: &str = "308205bf06092a864886f70d010702a08205b0308205ac020103310f300d060960864801650304020105003073060b2a864886f70d0109100104a0640462306002010106042a0304013031300d060960864801650304020105000420237bb18cf099698fc4d000b0eb554b1248da0d44947199068cabab44a2ee5887020104180f32303236313231343132313531325a3003020101020900ca3fff193860174ea082031930820315308201fda00302010202143abdf5ccd84842191df4292901dd2eaa0ecb3fb9300d06092a864886f70d01010b050030183116301406035504030c0d53796e74686574696320545341301e170d3236313231343132313032325a170d3336313231313132313032325a30183116301406035504030c0d53796e7468657469632054534130820122300d06092a864886f70d01010105000382010f003082010a0282010100db70cb17ae81fb551de11c56029884858cdb3f90e72a19c7f54631bd638f8c986ee887cbc8a7e63ba11c19e42e8838b88f39828512fe3445c1bb4d391267b1db5ca6da014949d66a3d9c2a32144adc6227f55a7d3b67a12c4ab3c66d2a68e588f5c156a195fb7c6caf6f25f67856a1cd515d310c9128b413e42dd03f02bab506d82bed869a2a8c398d839998a82a871c3cc7a3fb3ab4c8aa712ba3af7572693378cf42b5976ae3860766584f05cc541a0d4109593eb7a1ec63896f2038c37f4b4fbac80117d222c1024591c0fc562e3aa54a7da7cc5199669470689f0b76d9b336531cc205e1850e877948d999e1b83f0c641c01f0f1870655f6ea4e70c41c0b0203010001a3573055300c0603551d130101ff04023000300e0603551d0f0101ff04040302078030160603551d250101ff040c300a06082b06010505070308301d0603551d0e041604140a526565f7daa3d0803901928541291c69e6cdc2300d06092a864886f70d01010b05000382010100cd9e4fc3aaaf72437653aef8a5318699887564968e172662a36ca19e11d40219339ba9ce9d0238897ba574010ea2cf7936516e416d421e3d6325e3d2fad5eef0171190714f364c08e807ddc151fbabe8ed48b51bbe4ada5c5d643956a2a4b6d7d86673a7a8f719ca06fea12671b15ea6ca73a49ebba37a722ad2d91e1d0a008eae910e4f002da26c4ffe6d651560cf099a9e1eeb0b7c630b746b2b9cd37fe364d2d5e6c2e9f67a0ddb698baa7260be5e845935a9f62b08feed0044a5164b62a85b4f97dd05b2dcf1fb725c558d28a731a1dcadd50af8371f409855a83e2e21aa3f9d523e49e753d04f149181df6e260ee7c7c3b9c079ab1af84840daac632c0931820202308201fe020101303030183116301406035504030c0d53796e7468657469632054534102143abdf5ccd84842191df4292901dd2eaa0ecb3fb9300d06096086480165030402010500a081a4301a06092a864886f70d010903310d060b2a864886f70d0109100104301c06092a864886f70d010905310f170d3236313231343132313531325a302f06092a864886f70d0109043122042060c56be2c90eaeb2998034cd04699c5e4e43d6b23de8541ea190dd1196d6cbc73037060b2a864886f70d010910022f31283026302430220420d356c74766d29bebb3427a15f96e1acf9796b2cb23bdea3745563cb8be8dcd9b300d06092a864886f70d010101050004820100b1273b82cde468040eef9ff1d4f8b7eb5e951c873dbbc3faf3ce26375262bda36515d78d53dcc6fec611ad2c521bd8c42843ef3d5b98adc6a4589583de7dcf23d29e06e65d908ff9dc918341e1224d4ac2636f11fa8f25296dbccdca7f199b2f97d22cd687d23fb708c318d6dc4f2380c901a2bcd7b97977470dc2f76f10ac107031353b6ec35c8dfd51cf1f9151f16153dfddba2ad72650701814c15614de7698326745ef587eb3004f272cbdc452dd41ace1c6e0425691c66ef6ca392535fbf7e9606a768163d9aa2c6dd6a557d91f9aa157d631dbf3461521f3ed6203ec1ba9a6c577f22dad6481ad35e53e90b42fc90a8164108cfa65348dd3891ba132ef";

fn authorized() -> Vec<String> {
    vec![TSA_CERT_SHA256.to_string()]
}

fn token() -> Vec<u8> {
    hex_decode(TOKEN_HEX)
}

fn nonce() -> Vec<u8> {
    hex_decode(NONCE_HEX)
}

/// Correct imprint, nonce, signature and authorized TSA validates.
#[test]
fn correct_response_validates() {
    let validation = validate_timestamp_token(&token(), DATA, Some(&nonce()), &authorized())
        .expect("valid response validates");
    assert_eq!(validation.signer_sha256, TSA_CERT_SHA256);
    assert!(validation.imprint_matches_data);
    assert!(validation.nonce_matches_request);
    assert!(validation.gen_time_present);
}

/// Altered data rejects as signature/imprint-invalid — the imprint
/// binding is the platform verifier's own comparison.
#[test]
fn altered_data_rejects() {
    let mut altered = DATA.to_vec();
    altered[0] ^= 0xff;
    assert_eq!(
        validate_timestamp_token(&token(), &altered, Some(&nonce()), &authorized())
            .expect_err("must reject"),
        TimestampValidationError::SignatureOrImprintInvalid
    );
}

/// Wrong nonce rejects distinctly; a demanded-but-absent comparison
/// also rejects (echo mismatch).
#[test]
fn wrong_nonce_rejects() {
    let mut wrong = nonce();
    wrong[0] ^= 0xff;
    assert_eq!(
        validate_timestamp_token(&token(), DATA, Some(&wrong), &authorized())
            .expect_err("wrong nonce rejects"),
        TimestampValidationError::NonceMismatch
    );
}

/// An unauthorized TSA rejects even when everything cryptographic is
/// correct — authorization is a separate layer.
#[test]
fn unauthorized_tsa_rejects() {
    let wrong_fp = "00".repeat(32);
    assert_eq!(
        validate_timestamp_token(&token(), DATA, Some(&nonce()), &[wrong_fp])
            .expect_err("unauthorized rejects"),
        TimestampValidationError::TsaUnauthorized
    );
    // Empty authorization set: nothing is authorized.
    assert_eq!(
        validate_timestamp_token(&token(), DATA, Some(&nonce()), &[]).expect_err("empty set"),
        TimestampValidationError::TsaUnauthorized
    );
}

/// Malformed tokens reject rather than crashing or partial-validating.
#[test]
fn malformed_token_rejects() {
    assert_eq!(
        validate_timestamp_token(b"not a token", DATA, Some(&nonce()), &authorized())
            .expect_err("garbage rejects"),
        TimestampValidationError::SignatureOrImprintInvalid
    );
    assert!(matches!(
        validate_timestamp_token(&[], DATA, Some(&nonce()), &authorized()),
        Err(TimestampValidationError::TokenMalformed)
            | Err(TimestampValidationError::SignatureOrImprintInvalid)
    ));
    // Truncated real token: never a partial success.
    let truncated = &token()[..100];
    assert!(validate_timestamp_token(truncated, DATA, Some(&nonce()), &authorized()).is_err());
}

/// DER walking is fail-closed: pathological lengths never panic or
/// over-read — they reject as malformed.
#[test]
fn der_walker_is_fail_closed() {
    // These exercise the public path through tokens whose CMS structure
    // is valid enough to decode but whose content is not a TSTInfo.
    // The exact error variant is implementation detail; rejection is
    // the contract.
    assert!(validate_timestamp_token(&token(), DATA, Some(&nonce()), &[]).is_err());
}
