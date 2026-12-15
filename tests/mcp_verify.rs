//! Instrumented MCP client evidence: pdf_verify_inspect and pdf_verify_run
//! return the same semantic result as the CLI, denial behavior matches the
//! bounded contract, and discovery exposes exactly the supported tools.

use serde_json::{Value, json};

mod revocation_data;
use revocation_data::*;

fn hex_bytes(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
        .collect()
}

/// Drive the in-process stdio server with framed messages; collect responses.
fn converse(messages: &[Value]) -> Vec<Value> {
    let mut input_bytes = Vec::new();
    for message in messages {
        input_bytes.extend_from_slice(serde_json::to_string(message).unwrap().as_bytes());
        input_bytes.push(b'\n');
    }
    let mut input = std::io::BufReader::new(input_bytes.as_slice());
    let mut output = Vec::new();
    let mut diagnostics = Vec::new();
    let code = signet::mcp::serve_stdio(&mut input, &mut output, &mut diagnostics);
    assert_eq!(
        code,
        0,
        "diagnostics: {}",
        String::from_utf8_lossy(&diagnostics)
    );
    String::from_utf8(output)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn meta() -> Value {
    json!({"_meta": {
        "io.modelcontextprotocol/protocolVersion": signet::mcp::MCP_PROTOCOL_VERSION,
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": {"name": "instrumented-test-client", "version": "1.0"}
    }})
}

fn call(id: u64, tool: &str, arguments: Value) -> Value {
    let mut params = meta();
    params["name"] = json!(tool);
    params["arguments"] = arguments;
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": params})
}

fn fixture_path(fixture: &std::path::Path, name: &str, hex: &str) -> std::path::PathBuf {
    let path = fixture.join(name);
    std::fs::write(&path, hex_bytes(hex)).unwrap();
    path
}

fn new_fixture(label: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("signet-mcp-{label}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn cli_json(args: &[&str]) -> Value {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(args)
        .output()
        .unwrap();
    serde_json::from_slice(&output.stdout).unwrap()
}

fn tool_envelope(response: &Value) -> Value {
    serde_json::from_str(response["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
}

fn pdf_args(
    pdf: &std::path::Path,
    root: &std::path::Path,
    crl: &std::path::Path,
) -> (Value, Vec<String>) {
    let args = json!({
        "path": pdf.to_str().unwrap(),
        "trust_anchors": [root.to_str().unwrap()],
        "crls": [crl.to_str().unwrap()],
    });
    let cli = [
        "pdf",
        "verify-integrity",
        "--json",
        pdf.to_str().unwrap(),
        "--trust-anchor",
        root.to_str().unwrap(),
        "--crl",
        crl.to_str().unwrap(),
    ]
    .iter()
    .map(|part| part.to_string())
    .collect();
    (args, cli)
}

#[test]
fn tools_list_exposes_exactly_the_supported_operations() {
    let params = meta();
    let list = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": params});
    let responses = converse(&[list]);
    let tools = responses[0]["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "signet_describe_contracts",
            "pdf_verify_inspect",
            "pdf_verify_run",
            "document_preview",
            "identity_list",
            "xml_preview",
            "xml_execute",
            "token_inspect",
            "certificate_inspect",
            "certificate_export_preview",
            "certificate_export_execute",
            "doctor_preview",
            "doctor_run",
            "pdf_sign_preview",
            "pdf_sign_execute",
            "install_preview",
            "timestamp_preview",
            "timestamp_execute",
            "identity_token_preview",
            "cms_preview",
            "cms_inspect",
            "cms_execute",
            "audit_preview",
            "audit_execute",
            "batch_preview",
            "batch_execute",
            "form_inspect",
            "form_preview",
            "renewal_preview",
            "renewal_handoff"
        ]
    );
    assert_eq!(tools[1]["inputSchema"]["additionalProperties"], false);
    assert_eq!(tools[1]["inputSchema"]["required"], json!(["path"]));
    // Online verification makes network requests; inspection never does.
    assert_eq!(tools[1]["annotations"]["openWorldHint"], false);
    assert_eq!(tools[2]["annotations"]["openWorldHint"], true);
}

#[test]
fn inspect_result_matches_cli_semantics_exactly() {
    let fixture = new_fixture("inspect-parity");
    let pdf = fixture_path(&fixture, "revac.pdf", REVAC_PDF);
    let responses = converse(&[call(
        1,
        "pdf_verify_inspect",
        json!({"path": pdf.to_str().unwrap()}),
    )]);
    assert!(responses[0]["error"].is_null(), "{:?}", responses[0]);
    let mcp_result = tool_envelope(&responses[0]);
    let cli_result = cli_json(&["pdf", "inspect", "--json", pdf.to_str().unwrap()]);
    assert_eq!(mcp_result["operation"], "pdf-inspect");
    // Whole-envelope equality including warnings, data and status.
    assert_eq!(mcp_result, cli_result);
}

#[test]
fn verify_run_result_matches_cli_semantics_exactly() {
    let fixture = new_fixture("verify-parity");
    let pdf = fixture_path(&fixture, "revac.pdf", REVAC_PDF);
    let root = fixture_path(&fixture, "root.der", REVAC_ROOT_CA);
    let crl = fixture_path(&fixture, "good.crl", CRL_GOOD);
    let (args, cli) = pdf_args(&pdf, &root, &crl);
    let responses = converse(&[call(1, "pdf_verify_run", args)]);
    assert!(responses[0]["error"].is_null(), "{:?}", responses[0]);
    let mcp_result = tool_envelope(&responses[0]);
    let cli_result = cli_json(&cli.iter().map(String::as_str).collect::<Vec<_>>());
    assert_eq!(mcp_result["data"]["document_integrity"], "valid");
    assert_eq!(mcp_result["data"]["network_mode"], "offline");
    // Whole-envelope equality: status, signatures, endpoints, warnings.
    assert_eq!(mcp_result, cli_result);
}

#[test]
fn denial_behavior_is_strict_and_safe() {
    let fixture = new_fixture("denial");
    let pdf = fixture_path(&fixture, "revac.pdf", REVAC_PDF);
    let good = pdf.to_str().unwrap();
    let cases = [
        call(1, "pdf_verify_inspect", json!({})),
        call(2, "pdf_verify_inspect", json!({"path": good, "extra": 1})),
        call(3, "pdf_verify_inspect", json!({"path": 42})),
        call(4, "pdf_verify_inspect", json!({"path": "x".repeat(2000)})),
        call(5, "pdf_verify_run", json!({"path": good, "online": "yes"})),
        call(6, "pdf_verify_run", json!({"path": good, "crls": [42]})),
        call(
            7,
            "pdf_verify_run",
            json!({"path": good, "crls": vec![good; 33]}),
        ),
        call(8, "pdf_sign_execute", json!({"path": good})),
    ];
    for (index, response) in converse(&cases).iter().enumerate() {
        assert_eq!(
            response["error"]["code"],
            -32602,
            "case {} must reject: {response}",
            index + 1
        );
    }
}

#[test]
fn evidence_edge_cases_match_cli_skip_semantics() {
    let fixture = new_fixture("evidence-parity");
    let pdf = fixture_path(&fixture, "revac.pdf", REVAC_PDF);
    let root = fixture_path(&fixture, "root.der", REVAC_ROOT_CA);
    // Unreadable evidence silently skips in both interfaces — verdict
    // degrades to indeterminate, envelopes remain identical.
    let missing = fixture.join("missing.crl");
    let (args, cli) = pdf_args(&pdf, &root, &missing);
    let responses = converse(&[call(1, "pdf_verify_run", args)]);
    assert!(responses[0]["error"].is_null());
    let mcp_result = tool_envelope(&responses[0]);
    let cli_result = cli_json(&cli.iter().map(String::as_str).collect::<Vec<_>>());
    assert_eq!(mcp_result, cli_result);
    assert_eq!(mcp_result["data"]["document_integrity"], "indeterminate");
    // Oversized evidence (over the 1 MiB cap) is skipped, never read
    // unboundedly: indeterminate rather than good/revoked.
    let big = fixture.join("big.crl");
    let mut bytes = hex_bytes(CRL_GOOD);
    bytes.resize(1_048_577, 0);
    std::fs::write(&big, &bytes).unwrap();
    let (args, _) = pdf_args(&pdf, &root, &big);
    let responses = converse(&[call(2, "pdf_verify_run", args)]);
    assert_eq!(
        tool_envelope(&responses[0])["data"]["document_integrity"],
        "indeterminate"
    );
}

#[test]
fn configured_scope_confines_inputs() {
    // Process-level evidence: spawn the real server with the scope variable
    // set (no process-global env mutation inside the test binary).
    let fixture = new_fixture("scoped");
    let pdf = fixture_path(&fixture, "revac.pdf", REVAC_PDF);
    let root = fixture_path(&fixture, "root.der", REVAC_ROOT_CA);
    let foreign_dir = new_fixture("elsewhere");
    let foreign = fixture_path(&foreign_dir, "foreign.pdf", REVAC_PDF);
    let foreign_crl = fixture_path(&foreign_dir, "foreign.crl", CRL_GOOD);
    use std::io::Write as _;
    use std::process::{Command, Stdio};
    let mut child = Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(["mcp", "serve", "--stdio"])
        .env("SIGNET_MCP_ALLOWED_ROOTS", fixture.to_str().unwrap())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for message in [
        call(
            1,
            "pdf_verify_inspect",
            json!({"path": pdf.to_str().unwrap()}),
        ),
        call(
            2,
            "pdf_verify_inspect",
            json!({"path": foreign.to_str().unwrap()}),
        ),
        // Out-of-scope evidence must be silently skipped (not read), so the
        // verdict degrades to indeterminate exactly like missing evidence.
        call(
            3,
            "pdf_verify_run",
            json!({
                "path": pdf.to_str().unwrap(),
                "trust_anchors": [root.to_str().unwrap()],
                "crls": [foreign_crl.to_str().unwrap()],
            }),
        ),
    ] {
        writeln!(stdin, "{}", serde_json::to_string(&message).unwrap()).unwrap();
    }
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    let responses: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(responses.len(), 3);
    assert!(
        responses[0]["error"].is_null(),
        "in-scope input must execute: {:?}",
        responses[0]
    );
    assert_eq!(responses[1]["error"]["code"], -32602);
    assert!(
        responses[1]["error"]["data"]["reason"]
            .as_str()
            .unwrap()
            .contains("path-out-of-scope")
    );
    assert!(
        responses[2]["error"].is_null(),
        "out-of-scope evidence skips, not errors"
    );
    assert_eq!(
        tool_envelope(&responses[2])["data"]["document_integrity"],
        "indeterminate"
    );
}

#[test]
fn operational_failures_are_results_not_tool_errors() {
    let fixture = new_fixture("opfail");
    let missing = fixture.join("missing.pdf");
    let responses = converse(&[call(
        1,
        "pdf_verify_run",
        json!({"path": missing.to_str().unwrap()}),
    )]);
    assert!(
        responses[0]["error"].is_null(),
        "operational outcome must not be a tool error"
    );
    let envelope = tool_envelope(&responses[0]);
    assert_eq!(envelope["operation"], "pdf-verify-integrity");
    assert!(envelope["status"] != "success", "{envelope}");
    assert!(envelope["error"]["code"].is_string());
}
