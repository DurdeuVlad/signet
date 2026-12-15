//! Plan contract evidence for the execute arc (issue #26 slice 1):
//! the preview's canonical plan now carries execution-sufficient
//! binding — the FULL endpoint (not just the host, which could never
//! reject a changed path) and the explicit authorization set. Unbound
//! authorization is an explicit marker, never an omission.

#![cfg(windows)]

use signet::timestamp_preview::preview_timestamp_with_authorization;

fn input_file() -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "signet-plancontract-{}-{}.bin",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::write(&path, b"synthetic content for plan binding").unwrap();
    path
}

fn parameter<'a>(plan: &'a serde_json::Value, name: &str) -> Vec<&'a str> {
    plan["parameters"]
        .as_array()
        .map(|params| {
            params
                .iter()
                .filter(|p| p["name"].as_str() == Some(name))
                .filter_map(|p| p["value"].as_str())
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn plan_carries_full_endpoint_and_explicit_authorization() {
    let input = input_file();
    let fingerprint_a = "aa".repeat(32);
    let fingerprint_b = "bb".repeat(32);
    let (_preview, plan) = preview_timestamp_with_authorization(
        &input,
        Some("out.pdf"),
        "pades-b-t",
        "https://tsa.example.com:8443/sign",
        2_000_000_000,
        std::slice::from_ref(&fingerprint_a),
    )
    .expect("preview builds");
    let plan = plan.expect("executable preview yields a plan");
    let text = serde_json::to_string(&plan).unwrap();
    let json: serde_json::Value = serde_json::from_str(&text).unwrap();

    // The FULL endpoint — path and port included. Host-only binding
    // would accept https://tsa.example.com:9999/evil as "the same".
    let endpoints = parameter(&json, "tsa-endpoint");
    assert_eq!(
        endpoints,
        vec!["https://tsa.example.com:8443/sign"],
        "the exact endpoint rides in the plan"
    );
    // Authorization rides as named fingerprints.
    let authorized = parameter(&json, "authorized-tsas");
    assert_eq!(authorized, vec![fingerprint_a.as_str()]);
    // No unbound marker when authorization is explicit.
    assert!(
        parameter(&json, "certificate-binding").is_empty(),
        "explicit authorization replaces the unbound marker entirely"
    );

    // Multiple fingerprints accumulate — the set is the parameter.
    let (_p2, plan2) = preview_timestamp_with_authorization(
        &input,
        Some("out.pdf"),
        "pades-b-t",
        "https://tsa.example.com/sign",
        2_000_000_000,
        &[fingerprint_a.clone(), fingerprint_b.clone()],
    )
    .unwrap();
    let json2: serde_json::Value =
        serde_json::from_str(&serde_json::to_string(&plan2.unwrap()).unwrap()).unwrap();
    let joined = parameter(&json2, "authorized-tsas");
    assert_eq!(joined.len(), 1);
    assert_eq!(
        joined[0].split(' ').count(),
        2,
        "repeatable authorization accumulates in the single canonical parameter"
    );
}

#[test]
fn unbound_authorization_is_explicit_never_omitted() {
    let input = input_file();
    let (_preview, plan) = preview_timestamp_with_authorization(
        &input,
        Some("out.pdf"),
        "pades-b-t",
        "https://tsa.example.com/sign",
        2_000_000_000,
        &[],
    )
    .unwrap();
    let json: serde_json::Value =
        serde_json::from_str(&serde_json::to_string(&plan.unwrap()).unwrap()).unwrap();
    assert_eq!(
        parameter(&json, "certificate-binding"),
        vec!["unbound-offline-preview"],
        "unbound is an explicit marker — execute can refuse it precisely"
    );
    assert!(
        parameter(&json, "authorized-tsas").is_empty(),
        "no phantom authorization appears"
    );
}
