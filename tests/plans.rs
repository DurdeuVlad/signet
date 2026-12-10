#![cfg(windows)]

use std::{
    env, fs,
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
    thread,
};

use signet::plan::{CanonicalPlan, MAX_PLAN_BYTES};

const CERT: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const SOURCE: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const CANONICAL: &str = r#"{"certificate_sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","expected_side_effects":["read-input","token-use","write-output"],"expires_at_epoch":1893553445,"input_identity":"synthetic-input-文件 alpha","input_sha256":"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff","operation":"synthetic-sign","output_identity":"synthetic-output-文件 beta","parameters":[{"name":"profile","value":"synthetic-test"}],"policy_network":"offline","policy_trust":"unverified","schema_version":"1.0"}"#;
const REORDERED: &str = r#"{"schema_version":"1.0","policy_trust":"unverified","policy_network":"offline","parameters":[{"name":"profile","value":"synthetic-test"}],"output_identity":"synthetic-output-\u6587\u4ef6 beta","operation":"synthetic-sign","input_sha256":"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff","input_identity":"synthetic-input-\u6587\u4ef6 alpha","expires_at_epoch":1893553445,"expected_side_effects":["read-input","token-use","write-output"],"certificate_sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}"#;
const DIGEST: &str = "b7e624e87b129892bedb0ac6d5101f47865f5eac5cfbab1527491049201b627e";

fn run(input: &str, args: &[&str], directory: Option<&Path>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_signet"));
    command
        .args(["plan", "validate"])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(directory) = directory {
        command.current_dir(directory);
    }
    let mut child = command.spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(input.as_bytes()).unwrap();
    drop(stdin);
    child.wait_with_output().unwrap()
}

fn json(output: &Output) -> serde_json::Value {
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn canonical_vector_is_stable_across_repeated_library_runs() {
    for _ in 0..20 {
        let (canonical, digest) = CanonicalPlan::validate_text(REORDERED, None).unwrap();
        assert_eq!(canonical, CANONICAL);
        assert_eq!(digest, DIGEST);
        assert!(CanonicalPlan::validate_text(REORDERED, Some(DIGEST)).is_ok());
    }
}

#[test]
fn human_and_json_validation_agree_and_write_nothing() {
    let directory = env::temp_dir().join(format!("signet-plan-{}", std::process::id()));
    fs::create_dir(&directory).unwrap();
    let human = run(CANONICAL, &[], Some(&directory));
    let machine = run(REORDERED, &[DIGEST, "--json"], Some(&directory));
    assert_eq!(human.status.code(), Some(0));
    assert_eq!(machine.status.code(), Some(0));
    assert!(human.stderr.is_empty() && machine.stderr.is_empty());
    let text = String::from_utf8(human.stdout).unwrap();
    assert!(text.contains("operation=plan-validate"));
    assert!(text.contains("validation=schema-only"));
    assert!(text.contains("execution_authorization=none"));
    assert!(text.contains(&format!("digest={DIGEST}")));
    assert!(text.contains("warning=digest-not-authorization"));
    let value = json(&machine);
    assert_eq!(value["operation"], "plan-validate");
    assert_eq!(value["status"], "success");
    assert_eq!(value["data"]["digest"], DIGEST);
    assert_eq!(value["data"]["execution_authorization"], "none");
    assert_eq!(value["data"]["validation"], "schema-only");
    assert_eq!(value["warnings"][0], "digest-not-authorization");
    assert_eq!(fs::read_dir(&directory).unwrap().count(), 0);
    fs::remove_dir(directory).unwrap();
}

#[test]
fn invalid_plans_fail_closed() {
    let duplicate = format!("{{\"schema_version\":\"1.0\",{}", &CANONICAL[1..]);
    let extra_parameter = "{\"name\":\"profile\",\"value\":\"synthetic-test\"},{\"name\":\"alpha\",\"value\":\"other\"}";
    let cases = [
        CANONICAL.replace("\"schema_version\":\"1.0\"", "\"schema_version\":\"2.0\""),
        CANONICAL.replace(
            "\"schema_version\"",
            "\"extra_security\":true,\"schema_version\"",
        ),
        CANONICAL.replace(
            "\"policy_network\"",
            "\"policy_extra\":true,\"policy_network\"",
        ),
        duplicate,
        "{".to_string(),
        CANONICAL.replace(CERT, &CERT.to_uppercase()),
        CANONICAL.replace("1893553445", "0"),
        CANONICAL.replace("\"read-input\"", "\"network-access\""),
        CANONICAL.replace("\"read-input\"", "\"execute-shell\""),
        CANONICAL.replace(
            "{\"name\":\"profile\",\"value\":\"synthetic-test\"}",
            extra_parameter,
        ),
        CANONICAL.replace("alpha", "alpha\\n"),
        CANONICAL.replace("alpha", "alpha\\u2028"),
        CANONICAL.replace("\"output_identity\":\"synthetic-output-文件 beta\",", ""),
    ];
    for input in cases {
        let output = run(&input, &["--json"], None);
        assert_eq!(output.status.code(), Some(2));
    }
    let oversized = " ".repeat(MAX_PLAN_BYTES + 1);
    let output = run(&oversized, &["--json"], None);
    assert_eq!(json(&output)["error"]["code"], "plan-too-large");
}

#[test]
fn changed_bound_inputs_do_not_match_the_original_digest() {
    let zeroes = "0".repeat(64);
    for input in [
        CANONICAL.replace(SOURCE, &zeroes),
        CANONICAL.replace("1893553445", "1893553446"),
    ] {
        let output = run(&input, &[DIGEST, "--json"], None);
        assert_eq!(output.status.code(), Some(2));
        assert_eq!(json(&output)["error"]["code"], "plan-digest-mismatch");
    }
}

#[test]
fn unicode_space_identities_and_concurrent_processes_repeat_the_digest() {
    assert!(CANONICAL.contains("文件 alpha"));
    thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|_| scope.spawn(|| run(CANONICAL, &["--json"], None)))
            .collect();
        for handle in handles {
            let output = handle.join().unwrap();
            assert_eq!(output.status.code(), Some(0));
            assert_eq!(json(&output)["data"]["digest"], DIGEST);
        }
    });
}

#[test]
fn plan_free_text_canaries_do_not_cross_result_output() {
    let pin = "synthetic-pin-canary-3f9a";
    let credential = "synthetic-credential-canary-b52c";
    let document = "synthetic-document-canary-e91d";
    let input = CANONICAL
        .replace("synthetic-input-文件 alpha", pin)
        .replace("synthetic-output-文件 beta", document)
        .replace("synthetic-test", credential);
    for json_mode in [false, true] {
        let args: &[&str] = if json_mode { &["--json"] } else { &[] };
        let output = run(&input, args, None);
        assert_eq!(output.status.code(), Some(0));
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        for canary in [pin, credential, document] {
            assert!(!combined.contains(canary), "plan output leaked {canary}");
        }
        assert!(combined.contains("digest=") || combined.contains("\"digest\""));
    }
}
