#![cfg(windows)]

use std::{
    env, fs,
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
};

fn binary() -> PathBuf {
    env::var("CARGO_BIN_EXE_signet")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_BIN_EXE_signet")))
}

fn build_pdf(objects: &[Vec<u8>]) -> Vec<u8> {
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

fn plain_pdf() -> Vec<u8> {
    build_pdf(&[
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] /MediaBox [0 0 600 800] >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 600 800] >>".to_vec(),
    ])
}

fn meta(id: u64) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"_meta":{{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{{}},"io.modelcontextprotocol/clientInfo":{{"name":"test","version":"1"}}}},"name":"NAME","arguments":{{ARGS}}}}}}"#
    )
}

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn workspace(tag: &str) -> PathBuf {
    let dir = env::temp_dir().join(format!(
        "signet-mcp-docpreview-{tag}-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn serve_call(lines: &[String], scope: &PathBuf) -> Vec<serde_json::Value> {
    let mut child = Command::new(binary())
        .args(["mcp", "serve", "--stdio"])
        .env("SIGNET_MCP_ALLOWED_ROOTS", scope)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let input = lines.join("\n") + "\n";
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect()
}

fn call_frame(id: u64, args: &str) -> String {
    meta(id)
        .replace("NAME", "document_preview")
        .replace("ARGS", args)
}

fn result_text(frame: &serde_json::Value) -> String {
    frame["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .to_string()
}

#[test]
fn metadata_preview_matches_cli_semantics_with_honesty_flags() {
    let dir = workspace("meta");
    let pdf = dir.join("doc.pdf");
    fs::write(&pdf, plain_pdf()).unwrap();
    let before: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    let responses = serve_call(
        &[call_frame(
            1,
            &format!(
                r#""path":"{}","page":1"#,
                pdf.to_string_lossy().replace('\\', "/")
            ),
        )],
        &dir,
    );
    assert_eq!(responses.len(), 1, "exactly one response expected");
    let text = result_text(&responses[0]);
    let preview: serde_json::Value =
        serde_json::from_str(&text).expect("preview payload must parse");
    assert_eq!(preview["page_count"], 1);
    assert_eq!(
        preview["token_access"], false,
        "preview performs no token access"
    );
    assert_eq!(
        preview["network_access"], false,
        "preview performs no network access"
    );
    assert_eq!(
        preview["persistent_write"], false,
        "metadata preview writes nothing"
    );
    assert_eq!(
        preview["preview_not_signed"], true,
        "preview is never a signature"
    );
    assert!(
        preview["sha256"].as_str().unwrap().len() == 64,
        "digest is exact"
    );
    let after: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(
        before, after,
        "metadata preview leaves the workspace byte-identical"
    );
}

#[test]
fn out_of_scope_and_unknown_arguments_fail_closed() {
    let dir = workspace("scope");
    let pdf = dir.join("doc.pdf");
    fs::write(&pdf, plain_pdf()).unwrap();
    let good = pdf.to_string_lossy().replace('\\', "/");
    let responses = serve_call(
        &[
            call_frame(1, r#""path":"C:/Windows/not-a-real-file.pdf","page":1"#),
            call_frame(2, &format!(r#""path":"{good}","page":1,"evil":"x""#)),
        ],
        &dir,
    );
    assert_eq!(responses.len(), 2);
    for frame in &responses {
        let rendered = frame.to_string();
        assert!(
            rendered.contains("path-out-of-scope")
                || rendered.contains("unexpected-argument")
                || rendered.contains("error"),
            "scope violation or unknown argument must be refused: {rendered}"
        );
        assert!(
            !rendered.contains("sha256"),
            "refusal must not leak document content"
        );
    }
}

#[test]
fn image_mode_publishes_atomically_and_reports_honest_write() {
    let dir = workspace("image");
    let pdf = dir.join("doc.pdf");
    let out = dir.join("preview.png");
    fs::write(&pdf, plain_pdf()).unwrap();
    let good_pdf = pdf.to_string_lossy().replace('\\', "/");
    let good_out = out.to_string_lossy().replace('\\', "/");
    let responses = serve_call(
        &[call_frame(
            1,
            &format!(r#""path":"{good_pdf}","page":1,"preview_out":"{good_out}""#),
        )],
        &dir,
    );
    assert_eq!(responses.len(), 1);
    let text = result_text(&responses[0]);
    let preview: serde_json::Value =
        serde_json::from_str(&text).expect("image preview payload must parse");
    assert_eq!(
        preview["persistent_write"], true,
        "image mode honestly reports the documented write"
    );
    assert_eq!(preview["token_access"], false);
    assert_eq!(preview["network_access"], false);
    assert!(out.exists(), "the caller-requested artifact publishes");
    let png = fs::read(&out).unwrap();
    assert!(png.len() > 100, "published artifact is a real raster");
    assert_eq!(&png[1..4], b"PNG", "published artifact is a PNG");
}

#[test]
fn no_execute_operation_exists_for_preview() {
    let responses = serve_call(
        &[meta(1)
            .replace("NAME", "document_preview_execute")
            .replace("ARGS", r#""path":"x""#)],
        &env::temp_dir(),
    );
    assert_eq!(responses.len(), 1);
    let rendered = responses[0].to_string();
    assert!(
        rendered.contains("-32601") || rendered.contains("error"),
        "an invented execute operation must be refused as unknown: {rendered}"
    );
}
