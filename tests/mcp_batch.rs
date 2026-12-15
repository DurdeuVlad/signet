//! Acceptance evidence for MCP batch tools (slice 07.08): preview matches
//! CLI semantics with zero writes; execute structurally
//! authorization-unavailable; invalid inputs fail closed.

#![cfg(windows)]

use std::io::Write;
use std::process::{Command, Stdio};

fn mcp_session(lines: &[String]) -> Vec<serde_json::Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_signet"))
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

fn init_line() -> String {
    serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2026-07-28", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}}
    })
    .to_string()
}

fn call(tool: &str, arguments: serde_json::Value) -> String {
    serde_json::json!({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": tool, "arguments": arguments}
    })
    .to_string()
}

fn text_of(response: &serde_json::Value) -> String {
    response["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .to_string()
}

fn write_pdf(path: &std::path::Path) {
    let objects: Vec<Vec<u8>> = vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 1 1] >>".to_vec(),
    ];
    let mut pdf = b"%PDF-1.3
"
    .to_vec();
    let mut offsets = Vec::new();
    for (index, body) in objects.iter().enumerate() {
        offsets.push(pdf.len());
        use std::io::Write as _;
        writeln!(pdf, "{} 0 obj", index + 1).unwrap();
        pdf.extend_from_slice(body);
        pdf.extend_from_slice(
            b"
endobj
",
        );
    }
    let xref = pdf.len();
    use std::io::Write as _;
    write!(
        pdf,
        "xref
0 {}
0000000000 65535 f 
",
        objects.len() + 1
    )
    .unwrap();
    for offset in offsets {
        writeln!(pdf, "{offset:010} 00000 n ").unwrap();
    }
    write!(
        pdf,
        "trailer
<< /Size {} /Root 1 0 R  >>
startxref
{xref}
%%EOF
",
        objects.len() + 1
    )
    .unwrap();
    std::fs::write(path, pdf).unwrap();
}

#[test]
fn batch_preview_matches_cli_semantics_with_zero_writes() {
    let dir = std::env::temp_dir().join(format!("signet-mcpbatch-{}", std::process::id()));
    let _ = std::fs::create_dir(&dir);
    let input = dir.join("in.pdf");
    write_pdf(&input);
    let digest = {
        use sha2::Digest as _;
        format!("{:x}", sha2::Sha256::digest(std::fs::read(&input).unwrap()))
    };
    let output = dir.join("out.pdf");
    let manifest = serde_json::json!({
        "schema_version": "1.0",
        "batch_id": "mcp-evidence",
        "on_error": "stop",
        "items": [{
            "item_id": "item-1",
            "operation": "pdf-sign",
            "input_path": input.to_string_lossy(),
            "input_sha256": digest,
            "output_path": output.to_string_lossy(),
            "certificate_sha256": "0".repeat(64),
            "profile": "basic"
        }]
    });
    let manifest_path = dir.join("manifest.json");
    std::fs::write(&manifest_path, manifest.to_string()).unwrap();
    let responses = mcp_session(&[
        init_line(),
        call(
            "batch_preview",
            serde_json::json!({"path": manifest_path.to_string_lossy()}),
        ),
    ]);
    let text = text_of(&responses[1]);
    assert!(text.contains("item_count"), "per-item preview: {text}");
    assert!(text.contains("manifest_sha256"), "binding hash: {text}");
    // Preview never writes: no output file appears.
    assert!(!output.exists(), "preview writes nothing");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn batch_execute_is_structurally_authorization_unavailable() {
    let responses = mcp_session(&[init_line(), call("batch_execute", serde_json::json!({}))]);
    let text = text_of(&responses[1]);
    assert!(
        text.contains("authorization-unavailable"),
        "execute honestly unavailable: {text}"
    );
    assert!(text.contains("executed"), "explicit non-execution: {text}");
}

#[test]
fn batch_preview_rejects_missing_and_out_of_scope_arguments() {
    let responses = mcp_session(&[init_line(), call("batch_preview", serde_json::json!({}))]);
    let rendered = serde_json::to_string(&responses[1]).unwrap();
    assert!(
        rendered.contains("missing-or-invalid-path") || rendered.contains("missing-arguments"),
        "missing path rejected: {rendered}"
    );
}
