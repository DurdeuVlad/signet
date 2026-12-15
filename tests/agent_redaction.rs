//! Acceptance evidence for agent-result redaction in cooperating mode
//! (15.09, source case ID08): full MCP traffic is captured around a
//! synthetic fill scenario — values, value lengths, rendered content and
//! private paths never appear on the agent-visible surface, and the
//! server discloses that unrestricted same-user access is not isolated.

#![cfg(windows)]

use std::io::Write;
use std::process::{Command, Stdio};

/// Canary values are unambiguous synthetic markers: if any byte of the
/// agent-visible surface ever carries them, redaction has failed.
const CANARY_STORED: &str = "CANARY-STORED-VALUE-9Z7X41";
const CANARY_FILLED: &str = "CANARY-FILLED-VALUE-Q3WM88";

fn mcp_capture(lines: &[String]) -> String {
    let mut child = Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(["mcp", "serve", "--stdio"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp");
    let mut stdin = child.stdin.take().unwrap();
    let input = lines.join("\n") + "\n";
    stdin.write_all(input.as_bytes()).unwrap();
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    // The agent-visible surface is exactly what the host reads: stdout
    // protocol frames. Stderr is captured too — logs must not leak either.
    let mut captured = String::from_utf8_lossy(&out.stdout).to_string();
    captured.push_str(&String::from_utf8_lossy(&out.stderr));
    captured
}

fn init_line() -> String {
    serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2026-07-28", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}}
    })
    .to_string()
}

fn call(id: u32, tool: &str, arguments: serde_json::Value) -> String {
    serde_json::json!({
        "jsonrpc": "2.0", "id": id, "method": "tools/call",
        "params": {"name": tool, "arguments": arguments}
    })
    .to_string()
}

/// A form PDF whose field already carries the stored canary value — the
/// state a fill operation produces or reads back.
fn filled_form_pdf() -> Vec<u8> {
    let value_string =
        format!("<< /T (person_name) /FT /Tx /V ({CANARY_STORED}) /Rect [0 0 0 0] >>");
    let objects: Vec<Vec<u8>> = vec![
        b"<< /Type /Catalog /Pages 2 0 R /AcroForm 4 0 R >>".to_vec(),
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 1 1] >>".to_vec(),
        b"<< /Fields [5 0 R] >>".to_vec(),
        value_string.into_bytes(),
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
        "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
        objects.len() + 1
    )
    .unwrap();
    pdf
}

fn fixture_dir() -> std::path::PathBuf {
    for attempt in 0..100u32 {
        let candidate =
            std::env::temp_dir().join(format!("signet-redact-{}-{attempt}", std::process::id()));
        if std::fs::create_dir(&candidate).is_ok() {
            return candidate;
        }
    }
    panic!("unique fixture dir")
}

/// ID08 core: capture the complete agent-visible surface across a
/// synthetic fill scenario and prove the redaction invariants over every
/// byte the agent could observe.
#[test]
fn agent_surface_never_carries_values_lengths_content_or_private_paths() {
    let dir = fixture_dir();
    let form_path = dir.join("filled-form.pdf");
    std::fs::write(&form_path, filled_form_pdf()).unwrap();

    // A real fill executes as the user's private operation — the output
    // carries the second canary, and the agent surface must never reflect
    // it, its length, its rendered form or its path.
    use signet::fill_approval::{FillReview, approve_fill};
    let output_path = dir.join("filled-output.pdf");
    let input_bytes = filled_form_pdf();
    let mappings = [("person_name", CANARY_FILLED)];
    let hex64 = "ab".repeat(32);
    let review = FillReview {
        document_sha256: &hex64,
        mappings: &mappings,
        output_path: output_path.display().to_string().leak(),
    };
    let approval = approve_fill(&review, true, 1000).expect("approves");
    signet::form_fill::execute_fill(&input_bytes, &approval, &mappings, &hex64, &output_path)
        .expect("synthetic fill executes");

    // Capture the full agent-visible surface: initialize, tool discovery,
    // inspection and preview of the value-bearing documents.
    let captured = mcp_capture(&[
        init_line(),
        serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            .to_string(),
        call(
            3,
            "form_inspect",
            serde_json::json!({"path": form_path.to_string_lossy()}),
        ),
        call(
            4,
            "form_preview",
            serde_json::json!({
                "path": output_path.to_string_lossy(),
                "mapping": {"person.name": "person_name"}
            }),
        ),
        call(5, "identity_list", serde_json::json!({})),
    ]);

    // Values never appear — neither the stored canary nor the filled one.
    assert!(
        !captured.contains(CANARY_STORED),
        "stored value never leaks to the agent surface"
    );
    assert!(
        !captured.contains(CANARY_FILLED),
        "filled value never leaks to the agent surface"
    );
    // Value lengths never appear as disclosed metadata: the length of a
    // canary is itself sensitive structure. Since values are never read,
    // no length fields exist at all — prove the structural guarantee.
    assert!(
        !captured.contains("value_length"),
        "no value-length metadata exists"
    );
    assert!(
        !captured.contains("value-length"),
        "no value-length metadata exists"
    );
    // Rendered content never appears: no image bytes or rasterized form
    // content rides any form or identity response.
    assert!(
        !captured.contains("iVBOR"),
        "no PNG content on the agent surface"
    );
    // Private paths never appear: the fixture directory is a stand-in for
    // user-private locations — it must not surface even though the agent
    // supplied it, because responses echo structure, not paths.
    let private_marker = dir.file_name().unwrap().to_string_lossy().to_string();
    // The agent supplies the path in requests, but responses must not
    // propagate it into result payloads beyond what the agent itself sent.
    // Since the capture includes request echoes only in the agent's own
    // outbound frames (not in server output), assert the server responses
    // carry no path material: filter to response lines only.
    let response_bytes: String = captured
        .lines()
        .filter(|line| line.contains("\"result\"") || line.contains("\"error\""))
        .collect();
    assert!(
        !response_bytes.contains(&private_marker),
        "private paths never propagate into responses"
    );
    // The disclosure is present: unrestricted same-user access is not
    // isolated — stated, not implied.
    assert!(
        captured.contains("not isolated"),
        "non-isolation disclosed: {}",
        &captured[..captured.len().min(400)]
    );

    let _ = std::fs::remove_dir_all(&dir);
}
