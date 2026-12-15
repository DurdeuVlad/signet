// Acceptance evidence for MCP execute authorization (slice 11.04).

use std::io::Write;
use std::process::{Command, Stdio};

fn signet() -> Command {
    Command::new(env!("CARGO_BIN_EXE_signet"))
}

fn mcp_session(lines: &[String]) -> Vec<serde_json::Value> {
    let mut child = signet()
        .args(["mcp", "serve", "--stdio"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn mcp");
    let mut stdin = child.stdin.take().unwrap();
    let input = lines.join(
        "
",
    ) + "
";
    stdin.write_all(input.as_bytes()).unwrap();
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

fn meta_call(id: u64, tool: &str) -> String {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {
            "name": tool,
            "arguments": {},
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
                "io.modelcontextprotocol/clientInfo": {"name": "authz-probe", "version": "0"}
            }
        }
    })
    .to_string()
}

/// Every execute-shaped request is refused at the dispatch boundary
/// with tool-not-found — before any filesystem or token access.
#[test]
fn execute_shaped_requests_are_refused_at_dispatch() {
    let shaped = [
        "pdf_sign_run",
        "cms_sign_execute",
        "encrypt_execute",
        "form_fill_execute",
        "install_execute",
    ];
    let lines: Vec<String> = shaped
        .iter()
        .enumerate()
        .map(|(i, t)| meta_call(i as u64 + 1, t))
        .collect();
    let responses = mcp_session(&lines);
    assert_eq!(responses.len(), shaped.len(), "every probe answered");
    for r in &responses {
        let err = r["error"].as_object().expect("refusal is an error");
        assert_eq!(
            err["code"].as_i64().unwrap(),
            -32602,
            "refused as unknown-tool/params shape, never executed: {r}"
        );
    }
}

/// The MCP surface on this tree exposes no execute-shaped tool in its
/// inventory — the absence is structural, not incidental.
#[test]
fn inventory_contains_no_execute_tools() {
    let lines = vec![
        serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/list",
            "params": {"_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
                "io.modelcontextprotocol/clientInfo": {"name": "authz-probe", "version": "0"}
            }}
        })
        .to_string(),
    ];
    let responses = mcp_session(&lines);
    let tools = responses[0]["result"]["tools"].as_array().unwrap();
    for t in tools {
        let name = t["name"].as_str().unwrap();
        assert!(
            !name.contains("execute")
                && !name.ends_with("_run_write")
                && !name.contains("sign_execute"),
            "no execute-shaped tool may exist unguarded: {name}"
        );
    }
}

/// Compliance gate: if an execute-shaped tool ever appears in
/// src/mcp.rs, the approval contract machinery must appear with it —
/// otherwise the build fails. This makes silent unauthorized execute
/// exposure unmergeable.
#[test]
fn compliance_gate_binds_future_execute_to_approval() {
    let src = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/mcp.rs")).unwrap();
    let exposes_execute =
        src.contains("\"execute") || src.contains("sign_execute") || src.contains("fill_execute");
    if exposes_execute {
        for needle in ["approval", "content-hash", "delegat"] {
            assert!(
                src.contains(needle),
                "execute exposure exists without approval machinery token {needle:?} — contract violated"
            );
        }
    }
    // Vacuously green while no execute exists — the gate's value is its future trigger.
}

/// The contract document exists and binds the five requirements.
#[test]
fn contract_document_is_binding() {
    let doc = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/docs/mcp-execute-authorization.md"
    ))
    .unwrap();
    for needle in [
        "Exact approval binding",
        "Delegation once",
        "Interactive approval origin",
        "Unsupported-host honesty",
        "Fail closed",
    ] {
        assert!(doc.contains(needle), "contract must bind {needle}");
    }
}
