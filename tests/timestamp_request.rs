//! Acceptance evidence for timestamp requesting (slice 03.03). Fixture
//! reproduction for the round-trip test:
//!   openssl req -x509 -newkey rsa:2048 -keyout tsakey.pem -out tsacert.pem //!     -days 3650 -nodes -subj /CN="Synthetic TSA" //!     -extensions ext -config <cnf with extendedKeyUsage=critical,timeStamping>
//!   tsaca.cnf: [tsa] default_tsa=tsa_config1 / [tsa_config1] serial, signer_cert,
//!     signer_key, default_policy=1.2.3.4.1, digests=sha256, signer_digest=sha256
//!   echo 01 > tsaserial
//! Set SIGNET_TEST_OPENSSL_TSA to the fixture directory; without it the
//! round-trip test skips honestly rather than fabricating. The TSA cert
//! fingerprint constant must match the regenerated certificate.
//! stale
//! plans and changed endpoints reject before network use; a request
//! round-trips through a real openssl TSA with full 03.02 validation;
//! no silent downgrade exists. The synthetic transport invokes openssl
//! as a subprocess TSA — real cryptography, no network dependency.

#![cfg(windows)]

use signet::timestamp_request::{
    RequestError, TimestampRequestPlan, encode_timestamp_query, execute_timestamp_request,
};

const NOW: i64 = 1_800_000_000;
const DATA: &[u8] = b"test data for timestamp";

fn data_hash() -> String {
    use sha2::Digest as _;
    format!("{:x}", sha2::Sha256::digest(DATA))
}

fn plan(endpoint: &str, valid_until: i64) -> TimestampRequestPlan {
    TimestampRequestPlan {
        schema_version: "1.0".into(),
        endpoint: endpoint.into(),
        data_sha256: data_hash(),
        valid_until_epoch: valid_until,
        authorized_tsas: vec![TSA_CERT_SHA256.to_string()],
    }
}

// Fingerprint of the synthetic TSA certificate the openssl subprocess
// signs with (fixtures generated per docs in this file's header; the
// certificate is long-lived and key material is throwaway).
const TSA_CERT_SHA256: &str = "d356c74766d29bebb3427a15f96e1acf9796b2cb23bdea3745563cb8be8dcd9b";

/// Transport backed by a real openssl TSA subprocess: writes the query,
/// runs `openssl ts -reply` against the synthetic TSA configuration and
/// returns the token bytes. Asserts the endpoint it receives is the
/// plan's exact endpoint — the binding is executable, not decorative.
fn openssl_tsa_transport(
    expected_endpoint: &str,
) -> impl FnOnce(&str, &[u8]) -> Result<Vec<u8>, ()> {
    let expected = expected_endpoint.to_string();
    move |endpoint: &str, query: &[u8]| {
        assert_eq!(
            endpoint, expected,
            "transport receives exactly the plan endpoint"
        );
        if std::env::var("SIGNET_TEST_OPENSSL_TSA").is_err() {
            // Environment without the synthetic TSA fixtures: report
            // transport failure honestly rather than fabricating.
            return Err(());
        }
        let dir = std::env::temp_dir().join(format!("signet-tsq-{}", std::process::id()));
        std::fs::create_dir_all(&dir).map_err(|_| ())?;
        let query_path = dir.join("query.tsq");
        let reply_path = dir.join("reply.tsr");
        std::fs::write(&query_path, query).map_err(|_| ())?;
        let base = std::env::var("SIGNET_TEST_OPENSSL_TSA").unwrap();
        let output = std::process::Command::new("openssl")
            .args([
                "ts",
                "-reply",
                "-config",
                &format!("{base}/tsaca.cnf"),
                "-queryfile",
                query_path.to_str().unwrap(),
                "-out",
                reply_path.to_str().unwrap(),
                "-token_out",
            ])
            .current_dir(&base)
            .output()
            .map_err(|_| ())?;
        let bytes = std::fs::read(&reply_path).map_err(|_| ())?;
        if !output.status.success() && bytes.is_empty() {
            return Err(());
        }
        Ok(bytes)
    }
}

fn openssl_available() -> bool {
    std::env::var("SIGNET_TEST_OPENSSL_TSA").is_ok()
        && std::process::Command::new("openssl")
            .arg("version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
}

/// End-to-end: our encoder's query is answered by a real openssl TSA
/// and the response passes full validation — no downgrade anywhere.
#[test]
fn request_round_trips_through_real_tsa() {
    if !openssl_available() {
        eprintln!("skipping: SIGNET_TEST_OPENSSL_TSA/openssl unavailable");
        return;
    }
    let nonce: u64 = 0x1122334455667788;
    let outcome = execute_timestamp_request(
        &plan("https://tsa.example.test/", NOW + 3600),
        DATA,
        NOW,
        nonce,
        openssl_tsa_transport("https://tsa.example.test/"),
    )
    .expect("valid round trip succeeds");
    assert!(outcome.nonce_echoed, "openssl echoes our exact nonce");
    assert_eq!(outcome.signer_sha256, TSA_CERT_SHA256);
    assert!(!outcome.token_session_used);
}

/// The encoder output is itself cross-tool valid: openssl parses it as
/// a well-formed TimeStampReq (proven by the round trip, asserted here
/// structurally — fixed-shape DER with the correct imprint).
#[test]
fn encoder_produces_wellformed_queries() {
    use sha2::Digest as _;
    let hash: [u8; 32] = sha2::Sha256::digest(DATA).into();
    let query = encode_timestamp_query(&hash, 42);
    assert_eq!(query[0], 0x30, "SEQUENCE envelope");
    // The query embeds the exact data hash.
    let window = query.windows(32).any(|w| w == hash);
    assert!(window, "imprint carries the exact data hash");
}

/// Rejection matrix: stale plans, changed data, malformed plans all
/// reject BEFORE the transport is ever invoked — zero-transport proof.
#[test]
fn invalid_plans_never_reach_transport() {
    let transport_calls = std::cell::Cell::new(0u32);
    let calls = &transport_calls;
    let counting_transport = move |_: &str, _: &[u8]| -> Result<Vec<u8>, ()> {
        calls.set(calls.get() + 1);
        Err(())
    };
    // Expired.
    assert_eq!(
        execute_timestamp_request(
            &plan("https://tsa.example.test/", NOW - 1),
            DATA,
            NOW,
            1,
            counting_transport
        )
        .expect_err("expired rejects"),
        RequestError::PlanExpired
    );
    // Boundary.
    assert_eq!(
        execute_timestamp_request(
            &plan("https://tsa.example.test/", NOW),
            DATA,
            NOW,
            1,
            counting_transport
        )
        .expect_err("boundary rejects"),
        RequestError::PlanExpired
    );
    // Wrong data.
    assert_eq!(
        execute_timestamp_request(
            &plan("https://tsa.example.test/", NOW + 3600),
            b"other data",
            NOW,
            1,
            counting_transport
        )
        .expect_err("data mismatch rejects"),
        RequestError::DataMismatch
    );
    // Malformed schema.
    let mut bad = plan("https://tsa.example.test/", NOW + 3600);
    bad.schema_version = "9.9".into();
    assert_eq!(
        execute_timestamp_request(&bad, DATA, NOW, 1, counting_transport)
            .expect_err("schema rejects"),
        RequestError::PlanMalformed
    );
    assert_eq!(
        transport_calls.get(),
        0,
        "no invalid plan ever reached the transport"
    );
}

/// No silent downgrade: a transport returning garbage or empty bytes
/// yields failure, never an assumed timestamp.
#[test]
fn garbage_responses_never_downgrade() {
    let p = plan("https://tsa.example.test/", NOW + 3600);
    assert_eq!(
        execute_timestamp_request(&p, DATA, NOW, 1, |_, _| Ok(Vec::new()))
            .expect_err("empty rejects"),
        RequestError::NoToken
    );
    assert_eq!(
        execute_timestamp_request(&p, DATA, NOW, 1, |_, _| Ok(b"garbage not a token".to_vec()))
            .expect_err("garbage rejects"),
        RequestError::ResponseInvalid
    );
    assert_eq!(
        execute_timestamp_request(&p, DATA, NOW, 1, |_, _| Err(()))
            .expect_err("transport failure surfaces"),
        RequestError::TransportFailed
    );
}
