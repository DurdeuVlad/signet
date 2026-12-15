//! Acceptance evidence for MCP form tools (slice 15.16): inspect returns
//! structural AcroForm facts with values never read; preview validates
//! reference mappings without resolving them — no vault, no values, no
//! persistent output; invalid inputs fail closed.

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
    let input = lines.join("\n") + "\n";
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

/// Minimal valid PDF carrying one text AcroForm field named `person_name`.
fn form_pdf() -> Vec<u8> {
    let objects: Vec<Vec<u8>> = vec![
        b"<< /Type /Catalog /Pages 2 0 R /AcroForm 4 0 R >>".to_vec(),
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 1 1] >>".to_vec(),
        b"<< /Fields [5 0 R] >>".to_vec(),
        b"<< /T (person_name) /FT /Tx /Rect [0 0 0 0] >>".to_vec(),
    ];
    let mut pdf = b"%PDF-1.3\n".to_vec();
    let mut offsets = Vec::new();
    for (index, body) in objects.iter().enumerate() {
        offsets.push(pdf.len());
        writeln!(pdf, "{} 0 obj", index + 1).unwrap();
        pdf.extend_from_slice(body);
        pdf.extend_from_slice(b"\nendobj\n");
    }
    let xref = pdf.len();
    write!(pdf, "xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).unwrap();
    for offset in offsets {
        writeln!(pdf, "{offset:010} 00000 n ").unwrap();
    }
    write!(
        pdf,
        "trailer\n<< /Size {} /Root 1 0 R  >>\nstartxref\n{xref}\n%%EOF\n",
        objects.len() + 1
    )
    .unwrap();
    pdf
}

fn fixture() -> std::path::PathBuf {
    for attempt in 0..100u32 {
        let candidate =
            std::env::temp_dir().join(format!("signet-mcpforms-{}-{attempt}", std::process::id()));
        if std::fs::create_dir(&candidate).is_ok() {
            let path = candidate.join("form.pdf");
            std::fs::write(&path, form_pdf()).unwrap();
            return path;
        }
    }
    panic!("unique fixture dir")
}

#[test]
fn form_inspect_returns_structure_with_values_never_read() {
    let path = fixture();
    let responses = mcp_session(&[
        init_line(),
        call(
            "form_inspect",
            serde_json::json!({"path": path.to_string_lossy()}),
        ),
    ]);
    let text = text_of(&responses[1]);
    assert!(text.contains("has_acroform"), "structure present: {text}");
    assert!(
        text.contains("person_name"),
        "field selector present: {text}"
    );
    assert!(
        text.contains("\"values_read\":false"),
        "values never read: {text}"
    );
    assert!(text.contains("input_sha256"), "input hash bound: {text}");
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn form_preview_validates_mapping_without_resolving_references() {
    let path = fixture();
    let responses = mcp_session(&[
        init_line(),
        call(
            "form_preview",
            serde_json::json!({
                "path": path.to_string_lossy(),
                "mapping": {"person.name": "person_name", "person.cnp": "absent_field"}
            }),
        ),
    ]);
    let text = text_of(&responses[1]);
    assert!(text.contains("eligible"), "eligibility verdicts: {text}");
    assert!(
        text.contains("field-absent"),
        "absent target honest: {text}"
    );
    assert!(
        text.contains("\"references_resolved\":false"),
        "references never resolved: {text}"
    );
    assert!(
        text.contains("\"vault_unlocked\":false"),
        "no vault access: {text}"
    );
    assert!(
        text.contains("\"persistent_write\":false"),
        "no persistent output: {text}"
    );
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn form_tools_reject_missing_arguments_and_malformed_input() {
    let responses = mcp_session(&[init_line(), call("form_inspect", serde_json::json!({}))]);
    let rendered = serde_json::to_string(&responses[1]).unwrap();
    assert!(
        rendered.contains("missing-or-invalid-path") || rendered.contains("missing-arguments"),
        "missing path rejected: {rendered}"
    );
    // Malformed input fails safely.
    let dir = std::env::temp_dir().join(format!("signet-mcpforms-bad-{}", std::process::id()));
    let _ = std::fs::create_dir(&dir);
    let bad = dir.join("bad.pdf");
    std::fs::write(&bad, b"not a pdf at all").unwrap();
    let responses = mcp_session(&[
        init_line(),
        call(
            "form_inspect",
            serde_json::json!({"path": bad.to_string_lossy()}),
        ),
    ]);
    let text = text_of(&responses[1]);
    assert!(
        text.contains("malformed-or-unsupported-input"),
        "malformed fails closed: {text}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
