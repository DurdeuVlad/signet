#![cfg(windows)]

//! CLI contract evidence for `form fill` (issue #117 slice B2): the
//! private execution verb refuses non-terminal invocation as
//! authorization-unavailable — the human confirmation path cannot be
//! piped — and fails input/plan errors distinctly. Interactive
//! ceremony coverage lives in the runner evidence; these tests prove
//! the agent-reachable surface never bypasses it.

fn workspace(tag: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "signet-fillcli-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&path).unwrap();
    path
}

fn cli(args: &[&str]) -> (serde_json::Value, Vec<u8>) {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(args)
        .output()
        .unwrap();
    (
        serde_json::from_slice(&output.stdout).unwrap_or(serde_json::json!({"unparsed": true})),
        output.stderr,
    )
}

#[test]
fn non_terminal_invocation_refuses_as_authorization_unavailable() {
    let dir = workspace("nonterminal");
    // Even with a fully valid plan/input pair, a piped invocation —
    // exactly how an agent process would call it — can never reach
    // the write because the human confirmation path is unavailable.
    let plan = dir.join("plan.json");
    std::fs::write(&plan, br#"{"schema":"signet.form.fill.plan.v1","input_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","identity_ref":"id:x","mappings":[{"target":"t","value_ref":"a.b"}]}"#).unwrap();
    let input = dir.join("in.pdf");
    std::fs::write(&input, b"%PDF-1.7").unwrap();
    let output_path = dir.join("out.pdf");
    let (envelope, _) = cli(&[
        "form",
        "fill",
        "--json",
        "--plan",
        plan.to_str().unwrap(),
        "--input",
        input.to_str().unwrap(),
        "--output",
        output_path.to_str().unwrap(),
    ]);
    assert_eq!(envelope["status"], "failed", "piped invocation refuses");
    assert_eq!(
        envelope["error"]["code"], "authorization-unavailable",
        "the exact honest reason — the trusted local path is absent"
    );
    assert!(
        !output_path.exists(),
        "nothing ever writes without the ceremony"
    );
}

#[test]
fn argument_validation_rejects_incomplete_invocations() {
    let (envelope, _) = cli(&["form", "fill", "--json", "--plan", "only-plan.json"]);
    assert_eq!(envelope["status"], "invalid");
}
