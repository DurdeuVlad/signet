//! R02 acceptance evidence: provider instructions display carries source
//! URL and retrieval provenance, explicit online lookup discloses the
//! endpoint, and nothing sensitive is ever sent.

use std::process::Command;

fn run(args: &[&str]) -> serde_json::Value {
    let output = Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(args)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(&stdout).unwrap_or_else(|_| panic!("envelope parse: {stdout}"))
}

#[test]
fn offline_display_carries_source_url_and_honest_provenance() {
    let envelope = run(&["renewal", "instructions", "--json"]);
    assert_eq!(envelope["operation"], "renewal-instructions");
    // Source URL displayed exactly — the official provider origin.
    assert_eq!(
        envelope["data"]["provider_source_url"],
        "https://digisign.ro/"
    );
    // Provenance honesty: no verified guidance exists, retrieval never,
    // staleness always indicated.
    assert_eq!(envelope["data"]["verified_guidance_available"], false);
    assert_eq!(envelope["data"]["retrieval_date"], "never");
    assert_eq!(envelope["data"]["stale_information"], true);
    assert_eq!(envelope["data"]["verify_at_source"], true);
    // Nothing sensitive transmitted structurally.
    assert_eq!(envelope["data"]["nothing_sensitive_sent"], true);
    // Offline default: no lookup performed.
    assert_eq!(envelope["data"]["online_lookup"], "not-requested");
    assert_eq!(envelope["data"]["endpoint_disclosed"], false);
}

#[test]
fn explicit_online_lookup_discloses_endpoint_and_capability_boundary() {
    let envelope = run(&["renewal", "instructions", "--online", "--json"]);
    // The endpoint is explicitly disclosed when online lookup is requested.
    assert_eq!(envelope["data"]["endpoint_disclosed"], true);
    assert_eq!(
        envelope["data"]["provider_source_url"],
        "https://digisign.ro/"
    );
    // The fetch machinery refuses HTTPS by design — reported honestly,
    // never a simulated retrieval.
    assert_eq!(
        envelope["data"]["online_lookup"],
        "https-unsupported-by-fetch-machinery"
    );
    // No identity scan, PIN, payment or certificate details anywhere in
    // the envelope — the payload is provenance-only by construction.
    let rendered = serde_json::to_string(&envelope).unwrap();
    for forbidden in ["pin", "payment", "cnp", "series"] {
        assert!(
            !rendered.to_lowercase().contains(forbidden),
            "no {forbidden} in envelope"
        );
    }
}
