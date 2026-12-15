#![cfg(windows)]

use std::{
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
};

fn binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_signet"))
}

fn frame(id: u64, name: &str, args: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"_meta":{{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{{}},"io.modelcontextprotocol/clientInfo":{{"name":"test","version":"1"}}}},"name":"{name}","arguments":{{{args}}}}}}}"#
    )
}

fn serve(lines: &[String]) -> Vec<serde_json::Value> {
    let mut child = Command::new(binary())
        .args(["mcp", "serve", "--stdio"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all((lines.join("\n") + "\n").as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect()
}

fn payload(frame: &serde_json::Value) -> serde_json::Value {
    serde_json::from_str(
        frame["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("{}"),
    )
    .expect("tool payload parses")
}

#[test]
fn doctor_preview_proposes_but_never_executes() {
    let responses = serve(&[frame(1, "doctor_preview", "")]);
    assert_eq!(responses.len(), 1);
    let preview = payload(&responses[0]);
    assert_eq!(
        preview["checks_run"], false,
        "preview never executes checks"
    );
    assert_eq!(preview["network_contact"], false);
    assert_eq!(preview["token_login"], false);
    assert_eq!(preview["persistent_write"], false);
    let checks = preview["checks"].as_array().unwrap();
    assert_eq!(checks.len(), 5, "default check set proposed");
    for check in checks {
        assert_eq!(
            check["state"], "proposed-not-run",
            "every check is a proposal, never a result"
        );
    }
}

#[test]
fn doctor_run_matches_cli_semantics_exactly() {
    let responses = serve(&[frame(1, "doctor_run", r#""checks":"clock""#)]);
    let run = payload(&responses[0]);
    assert_eq!(run["checks_run"], true);
    assert_eq!(run["network_mode"], "offline");
    assert_eq!(
        run["network_contact"], false,
        "offline is structural, not a promise"
    );
    assert_eq!(run["token_access"], false);
    assert_eq!(run["persistent_write"], false);
    assert!(run["evaluation_time_utc"].as_str().unwrap().ends_with('Z'));
    let results = run["results"].as_array().unwrap();
    assert_eq!(results.len(), 1, "exactly the selected check executes");
    assert_eq!(results[0]["id"], "clock");
    assert_eq!(results[0]["status"], "pass");

    // CLI comparison: identical semantic shape through the CLI verb.
    let cli = Command::new(binary())
        .args(["doctor", "run", "--checks", "clock", "--json"])
        .output()
        .unwrap();
    let cli_json: serde_json::Value =
        serde_json::from_str(&String::from_utf8_lossy(&cli.stdout)).unwrap();
    let cli_result = &cli_json["data"]["results"][0];
    assert_eq!(
        cli_result["status"], results[0]["status"],
        "CLI and MCP statuses agree"
    );
    assert_eq!(
        cli_result["reason"], results[0]["reason"],
        "CLI and MCP reasons agree"
    );
}

#[test]
fn online_optin_and_unknown_checks_and_execute_shapes_reject_closed() {
    let responses = serve(&[
        frame(1, "doctor_run", r#""checks":"clock","online":true"#),
        frame(2, "doctor_run", r#""checks":"not-a-check""#),
        frame(3, "doctor_fix", ""),
    ]);
    assert_eq!(responses.len(), 3);
    let first = responses[0].to_string();
    assert!(
        first.contains("unexpected-argument"),
        "the unimplemented network opt-in rejects as an unexpected argument, never silently ignored: {first}"
    );
    assert!(
        !first.contains("checks_run"),
        "a rejected run carries no results"
    );
    assert!(
        responses[1].to_string().contains("unknown-check-name"),
        "unknown check names reject before any observation"
    );
    let refusal = responses[2].to_string();
    assert!(
        refusal.contains("unknown-or-invalid-tool") || refusal.contains("-32601"),
        "no fix/repair/execute operation exists or may be invented: {refusal}"
    );
}

#[test]
fn frames_carry_no_secret_markers() {
    let responses = serve(&[frame(1, "doctor_preview", ""), frame(2, "doctor_run", "")]);
    for response in &responses {
        let rendered = response.to_string().to_lowercase();
        for marker in ["password", "private-key-value", "secret-value"] {
            assert!(
                !rendered.contains(marker),
                "frame carries no {marker} marker"
            );
        }
        // The word "pin" may appear only inside protective disclosure
        // language documenting what the checks never do — never as a
        // value. Strip the exact protective phrases, then nothing
        // pin-shaped may remain.
        let stripped = rendered
            .replace("accessing the pin", "")
            .replace("pins, private keys", "")
            .replace("the pin or a proxy password", "");
        assert!(
            !stripped.contains("pin"),
            "no pin value or reference outside protective disclosure: {}",
            &stripped[..stripped.len().min(200)]
        );
    }
}
