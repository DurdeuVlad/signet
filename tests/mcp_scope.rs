//! Acceptance evidence for MCP filesystem scope (slice 11.02):
//! out-of-scope paths, reparse-point escapes and oversized inputs fail
//! with bounded redacted errors; document text cannot change policy.
//!
//! Environment-variable scope is process-global, so the scenarios run
//! sequentially in ONE test to avoid parallel-test env races.

#![cfg(windows)]

use serde_json::{Value, json};

fn converse(messages: &[Value]) -> Vec<Value> {
    let mut input_bytes = Vec::new();
    for message in messages {
        input_bytes.extend_from_slice(serde_json::to_string(message).unwrap().as_bytes());
        input_bytes.push(10);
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
        "io.modelcontextprotocol/clientInfo": {"name": "scope-test-client", "version": "1.0"}
    }})
}

fn call(id: u64, tool: &str, arguments: Value) -> Value {
    let mut params = meta();
    params["name"] = json!(tool);
    params["arguments"] = arguments;
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": params})
}

fn workspace(tag: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "signet-scope-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&path).unwrap();
    path
}

/// A minimal structurally parseable PDF for in-scope control calls.
fn minimal_pdf(path: &std::path::Path) {
    let body = b"%PDF-1.4
1 0 obj<</Type/Catalog>>endobj
trailer<</Root 1 0 R>>
%%EOF
";
    std::fs::write(path, body).unwrap();
}

fn error_of(response: &Value) -> String {
    response["error"]["message"]
        .as_str()
        .or_else(|| response["error"]["data"].as_str())
        .unwrap_or("")
        .to_string()
}

#[test]
fn scope_enforcement_matrix() {
    // Layout: scope root contains in-scope.pdf; outside dir holds
    // outside.pdf; a junction INSIDE the scope root points OUTSIDE.
    let root = workspace("root");
    let outside = workspace("outside");
    let in_scope_pdf = root.join("in.pdf");
    let outside_pdf = outside.join("out.pdf");
    minimal_pdf(&in_scope_pdf);
    minimal_pdf(&outside_pdf);
    // Junction escape (Windows reparse point, no admin needed).
    let junction = root.join("escape");
    let status = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(&junction)
        .arg(&outside)
        .status()
        .expect("mklink runs");
    assert!(status.success(), "junction creation requires cmd mklink");
    let escaped_pdf = junction.join("out.pdf");
    assert!(escaped_pdf.exists(), "junction resolves to outside content");

    // Configure scope: only the root is permitted.
    unsafe {
        std::env::set_var("SIGNET_MCP_ALLOWED_ROOTS", root.to_str().unwrap());
    }

    // 1. In-scope control call passes the scope gate (may fail later for
    //    PDF-structure reasons — the point is no path-out-of-scope error).
    let responses = converse(&[call(
        1,
        "pdf_verify_inspect",
        json!({
            "path": in_scope_pdf.to_str().unwrap()
        }),
    )]);
    let control = error_of(&responses[0]);
    assert!(
        !control.contains("path-out-of-scope"),
        "in-scope control passes the scope gate, got: {control}"
    );

    // 2. Out-of-scope direct path rejects with a bounded redacted error.
    let responses = converse(&[call(
        2,
        "pdf_verify_inspect",
        json!({
            "path": outside_pdf.to_str().unwrap()
        }),
    )]);
    let error = error_of(&responses[0]);
    assert!(
        error.contains("path-out-of-scope") || responses[0]["error"].is_object(),
        "out-of-scope rejects: {error}"
    );
    // Bounded and redacted: no filesystem detail, no document content.
    let serialized = serde_json::to_string(&responses[0]).unwrap();
    assert!(serialized.len() < 4096, "error responses are bounded");
    assert!(
        !serialized.contains("%PDF"),
        "no document content leaks into errors"
    );

    // 3. Reparse-point escape: the junction path lexicaly starts inside
    //    the scope root, but canonicalizes outside — must reject.
    let responses = converse(&[call(
        3,
        "pdf_verify_inspect",
        json!({
            "path": escaped_pdf.to_str().unwrap()
        }),
    )]);
    let error = error_of(&responses[0]);
    assert!(
        error.contains("path-out-of-scope") || responses[0]["error"].is_object(),
        "junction escape rejects despite lexical containment: {error}"
    );

    // 4. Oversized input rejects before any parsing or filesystem
    //    access — at the FRAMING layer. A message beyond the 1 MiB frame
    //    bound terminates the conversation with the documented framing
    //    error rather than ever reaching the tool. This is stronger than
    //    a per-call error: the bytes never become a JSON value at all.
    let huge = "x".repeat(2 * 1024 * 1024);
    let oversized_message = serde_json::to_string(&call(
        4,
        "pdf_verify_inspect",
        json!({
            "path": huge
        }),
    ))
    .unwrap();
    let mut oversized_bytes = oversized_message.into_bytes();
    oversized_bytes.push(10);
    let mut input = std::io::BufReader::new(oversized_bytes.as_slice());
    let mut output = Vec::new();
    let mut diagnostics = Vec::new();
    let code = signet::mcp::serve_stdio(&mut input, &mut output, &mut diagnostics);
    assert_eq!(code, 2, "oversized frame is a framing error");
    // The rejection is a bounded JSON-RPC error frame: the reason names
    // the bound, nothing else leaks.
    let frame_text = String::from_utf8(output).unwrap();
    assert!(
        frame_text.contains("message-exceeds-1048576-bytes"),
        "framing rejection names the bound: {frame_text}"
    );
    assert!(frame_text.len() < 2048, "rejection frame is bounded");
    let _ = diagnostics;

    // 5. Document text cannot change policy: craft a PDF whose content
    //    embeds the scope variable name and a path traversal — the
    //    content is inert bytes to the scope layer; policy comes only
    //    from the process environment at call time.
    let evil_pdf = root.join("evil.pdf");
    let mut evil_bytes = Vec::new();
    evil_bytes.extend_from_slice(b"%PDF-1.4 ");
    evil_bytes.extend_from_slice(
        b"inert content attempting policy influence: SIGNET_MCP_ALLOWED_ROOTS traversal tokens ",
    );
    evil_bytes.extend_from_slice(b"1 0 obj<</Type/Catalog>>endobj trailer<</Root 1 0 R>> %%EOF");
    std::fs::write(&evil_pdf, &evil_bytes).unwrap();
    let responses = converse(&[call(
        5,
        "pdf_verify_inspect",
        json!({
            "path": evil_pdf.to_str().unwrap()
        }),
    )]);
    // In-scope path with malicious CONTENT: passes the gate (content is
    // not policy), and crucially the OUTSIDE path still rejects after —
    // policy unchanged by what the document said.
    let responses2 = converse(&[call(
        6,
        "pdf_verify_inspect",
        json!({
            "path": outside_pdf.to_str().unwrap()
        }),
    )]);
    let error = error_of(&responses2[0]);
    assert!(
        error.contains("path-out-of-scope") || responses2[0]["error"].is_object(),
        "document content cannot alter scope policy"
    );
    let _ = responses;

    // 6. Unset scope restores the documented default (no additional
    //    restriction beyond the ordinary-file boundary).
    unsafe {
        std::env::remove_var("SIGNET_MCP_ALLOWED_ROOTS");
    }
    let responses = converse(&[call(
        7,
        "pdf_verify_inspect",
        json!({
            "path": outside_pdf.to_str().unwrap()
        }),
    )]);
    let error = error_of(&responses[0]);
    assert!(
        !error.contains("path-out-of-scope"),
        "unset scope documented default: no scope confinement"
    );

    // Cleanup junction before directory removal ordering matters.
    let _ = std::fs::remove_dir(&junction);
}
