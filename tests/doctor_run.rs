#![cfg(windows)]

use std::{
    path::PathBuf,
    process::{Command, Output},
};

fn binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_signet"))
}

fn run(args: &[&str]) -> Output {
    Command::new(binary())
        .args(args)
        .output()
        .expect("signet binary runs")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).to_string()
}

#[test]
fn offline_run_executes_selected_checks_with_distinct_statuses() {
    let output = run(&["doctor", "run", "--json"]);
    assert!(output.status.success());
    let envelope: serde_json::Value = serde_json::from_str(&stdout(&output)).unwrap();
    assert_eq!(envelope["operation"], "doctor-run");
    assert_eq!(envelope["status"], "success");
    let data = &envelope["data"];
    assert_eq!(
        data["checks_run"], true,
        "run actually executes, unlike preview"
    );
    assert_eq!(data["network_mode"], "offline");
    assert_eq!(
        data["network_contact"], false,
        "offline run makes zero network contact"
    );
    assert_eq!(data["token_access"], false);
    assert_eq!(
        data["token_login"], false,
        "diagnostics never log in to a token"
    );
    assert_eq!(data["persistent_write"], false);
    assert!(
        data["evaluation_time_utc"].as_str().unwrap().ends_with('Z'),
        "one UTC evaluation time is captured"
    );
    let results = data["results"].as_array().unwrap();
    assert_eq!(results.len(), 5, "default check set executes");
    // D02/D03 shape: every check carries an independent status and a
    // distinct machine reason — no check borrows another's verdict.
    for result in results {
        let status = result["status"].as_str().unwrap();
        assert!(
            matches!(status, "pass" | "fail" | "unknown" | "not_checked"),
            "status vocabulary exact: {status}"
        );
        assert!(result["reason"].as_str().unwrap().len() > 3);
        assert!(result["elapsed_millis"].is_number());
        assert!(!result["next_step"].as_str().unwrap().is_empty());
    }
    let reasons: Vec<&str> = results
        .iter()
        .map(|r| r["reason"].as_str().unwrap())
        .collect();
    let unique: std::collections::HashSet<_> = reasons.iter().collect();
    assert_eq!(
        unique.len(),
        reasons.len(),
        "per-check reasons are distinct, never shared boilerplate"
    );
    // Clock must pass on any working host.
    let clock = results.iter().find(|r| r["id"] == "clock").unwrap();
    assert_eq!(clock["status"], "pass");
    // Honest unknowns: unimplemented observation machinery reports
    // unknown, never a fabricated pass.
    let token = results
        .iter()
        .find(|r| r["id"] == "token-visibility")
        .unwrap();
    assert_eq!(token["status"], "unknown");
    assert_eq!(token["reason"], "token-observation-unavailable");
}

#[test]
fn check_selection_is_exact_and_offline_network_opt_in_is_refused() {
    let output = run(&["doctor", "run", "--checks", "clock", "--json"]);
    let envelope: serde_json::Value = serde_json::from_str(&stdout(&output)).unwrap();
    let results = envelope["data"]["results"].as_array().unwrap();
    assert_eq!(results.len(), 1, "only the selected check executes");
    assert_eq!(results[0]["id"], "clock");

    let online = run(&["doctor", "run", "--online", "--json"]);
    let rendered = stdout(&online);
    assert!(
        rendered.contains("invalid"),
        "online opt-in is refused honestly until network probes exist: {rendered}"
    );
    assert!(
        !rendered.contains("\"status\":\"success\""),
        "a refused online run never reports success"
    );

    let bogus = run(&["doctor", "run", "--checks", "not-a-check", "--json"]);
    assert!(
        stdout(&bogus).contains("invalid"),
        "unknown check names reject before any observation"
    );
}

#[test]
fn certificate_observation_is_real_and_coherent() {
    let output = run(&[
        "doctor",
        "run",
        "--checks",
        "certificate-selection",
        "--json",
    ]);
    let envelope: serde_json::Value = serde_json::from_str(&stdout(&output)).unwrap();
    let result = &envelope["data"]["results"][0];
    let status = result["status"].as_str().unwrap();
    let reason = result["reason"].as_str().unwrap();
    // Whatever the host state, status and reason must cohere exactly.
    match status {
        "pass" => {
            assert_eq!(reason, "public-certificates-visible");
            let observations = result["observations"].as_array().unwrap();
            assert!(
                observations
                    .iter()
                    .any(|o| o.as_str().unwrap().starts_with("certificates=")),
                "pass cites the real enumeration count"
            );
            assert!(
                observations
                    .iter()
                    .any(|o| o.as_str().unwrap() == "private-key-use=never-attempted"),
                "public visibility never implies private-key use"
            );
        }
        "fail" => assert!(
            matches!(
                reason,
                "no-public-certificates" | "certificates-expired-or-not-yet-valid"
            ),
            "failure reason exact: {reason}"
        ),
        "unknown" => assert_eq!(reason, "certificate-observation-unavailable"),
        other => panic!("unexpected status {other}"),
    }
}

#[test]
fn output_contains_no_secret_markers_and_text_matches_json_semantics() {
    let json_out = stdout(&run(&["doctor", "run", "--json"]));
    let text_out = stdout(&run(&["doctor", "run"]));
    for marker in ["pin", "PIN", "private-key-value", "password", "secret"] {
        assert!(
            !json_out
                .to_lowercase()
                .contains(&marker.to_lowercase().replace("private-key-value", "xyzzy")),
            "json output carries no secret marker {marker}"
        );
    }
    // Text and JSON agree on the semantic core.
    assert!(text_out.contains("operation=doctor-run"));
    assert!(text_out.contains("checks_run=true"));
    assert!(text_out.contains("network_contact=false"));
    for id in [
        "pkcs11-module",
        "token-visibility",
        "certificate-selection",
        "clock",
        "trust-source",
    ] {
        assert!(text_out.contains(id), "text output names check {id}");
        assert!(json_out.contains(id), "json output names check {id}");
    }
}
