#![cfg(windows)]

use std::{
    env, fs,
    io::{self, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Command, Output},
    thread,
    time::Duration,
};

fn fixture(name: &str) -> PathBuf {
    let path = env::temp_dir().join(format!(
        "signet-document-preview-{name}-{}",
        std::process::id()
    ));
    fs::create_dir(&path).unwrap();
    path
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

fn geometry_pdf() -> Vec<u8> {
    build_pdf(&[
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Count 3 /Kids [3 0 R 4 0 R 5 0 R] /MediaBox [0 0 600 800] /CropBox [5 5 595 795] /Rotate 90 /UserUnit 3 >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /CropBox [10 20 300 400] /Rotate 270 /UserUnit 2 >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [500 700 -10 -20] /CropBox [600 800 0 0] /Rotate 0 /UserUnit 4 >>".to_vec(),
    ])
}

fn write_geometry_pdf(directory: &Path) -> PathBuf {
    let path = directory.join("geometry.pdf");
    fs::write(&path, geometry_pdf()).unwrap();
    path
}

fn run(path: &Path, page: &str, rect: Option<&str>, json: bool) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_signet"));
    command.args(["document", "preview"]);
    if json {
        command.arg("--json");
    }
    command.arg(path).args(["--page", page]);
    if let Some(rect) = rect {
        command.args(["--rect", rect]);
    }
    command.output().unwrap()
}

fn json(output: &Output) -> serde_json::Value {
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn first_last_rotated_and_cropped_pages_report_geometry() {
    let directory = fixture("geometry");
    let path = write_geometry_pdf(&directory);
    let expected = [
        (1, [5, 5, 595, 795], 90, 1_000_000),
        (2, [10, 20, 300, 400], 270, 2_000_000),
        (3, [0, 0, 500, 700], 0, 4_000_000),
    ];
    for (page, crop, rotate, user_unit) in expected {
        let output = run(&path, &page.to_string(), None, true);
        assert_eq!(output.status.code(), Some(0));
        let data = json(&output)["data"].clone();
        assert_eq!(data["page"], page);
        assert_eq!(data["page_count"], 3);
        assert_eq!(
            data["crop_box_millionths"],
            serde_json::json!(crop.map(|value| value * 1_000_000))
        );
        assert_eq!(data["rotate_degrees_clockwise"], rotate);
        assert_eq!(data["user_unit_millionths"], user_unit);
        assert_eq!(data["placement_rect_millionths"], serde_json::Value::Null);
        assert_eq!(data["sha256"].as_str().unwrap().len(), 64);
    }
}

#[test]
fn text_output_conveys_placement_and_no_side_effects_occur() {
    let directory = fixture("text");
    let path = write_geometry_pdf(&directory);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let output = run(&path, "2", Some("289,379,1,1"), false);
    assert_eq!(output.status.code(), Some(0));
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("page=2"));
    assert!(text.contains("page_count=3"));
    assert!(text.contains("placement_rect_millionths=[289000000,379000000,1000000,1000000]"));
    assert!(text.contains("rendering=not-performed"));
    assert!(text.contains("plan_status=not-created"));
    assert!(text.contains("preview_not_signed=true"));
    assert!(text.contains("token_access=false"));
    assert!(text.contains("network_access=false"));
    assert!(text.contains("persistent_write=false"));
    assert!(text.contains("warning=preview-not-a-signature-or-authorization"));
    thread::sleep(Duration::from_millis(100));
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
}

#[test]
fn invalid_page_placement_and_geometry_fail_closed() {
    let directory = fixture("invalid");
    let path = write_geometry_pdf(&directory);
    for (page, reason) in [("0", "invalid-arguments"), ("4", "invalid-preview-page")] {
        let output = run(&path, page, None, true);
        assert_eq!(output.status.code(), Some(2));
        assert_eq!(json(&output)["error"]["code"], reason);
    }
    for rect in ["0,0,0,1", "290,0,1,1", "1,2,3", "NaN,0,1,1"] {
        let output = run(&path, "2", Some(rect), true);
        assert_eq!(output.status.code(), Some(2));
        assert_eq!(
            json(&output)["error"]["code"],
            "invalid-signature-placement"
        );
    }
    let malformed = directory.join("malformed.pdf");
    let objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R >>".to_vec(),
    ];
    fs::write(&malformed, build_pdf(&objects)).unwrap();
    let output = run(&malformed, "1", None, true);
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(
        json(&output)["error"]["code"],
        "pdf-page-geometry-unsupported"
    );
}

#[test]
fn null_entries_fall_back_and_noninteger_geometry_fails_closed() {
    let directory = fixture("nulls");
    let path = directory.join("nulls.pdf");
    let objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] /MediaBox [0 0 600 800] /CropBox [10 10 590 790] /Rotate 90 >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /CropBox null /Rotate null /UserUnit null >>".to_vec(),
    ];
    fs::write(&path, build_pdf(&objects)).unwrap();
    let output = run(&path, "1", None, true);
    assert_eq!(output.status.code(), Some(0));
    let data = json(&output)["data"].clone();
    assert_eq!(
        data["crop_box_millionths"],
        serde_json::json!([10000000, 10000000, 590000000, 790000000])
    );
    assert_eq!(data["rotate_degrees_clockwise"], 90);
    assert_eq!(data["user_unit_millionths"], 1000000);

    let decimal = directory.join("decimal.pdf");
    let objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612.000031 792] >>".to_vec(),
    ];
    fs::write(&decimal, build_pdf(&objects)).unwrap();
    let output = run(&decimal, "1", None, true);
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(
        json(&output)["error"]["code"],
        "pdf-page-geometry-unsupported"
    );
}

#[test]
fn cyclic_or_inconsistent_page_tree_fails_closed() {
    let directory = fixture("tree");
    for (name, pages, page) in [
        (
            "cycle.pdf",
            b"<< /Type /Pages /Count 1 /Kids [3 0 R 2 0 R] /MediaBox [0 0 600 800] >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R >>".to_vec(),
        ),
        (
            "parent.pdf",
            b"<< /Type /Pages /Count 1 /Kids [3 0 R] /MediaBox [0 0 600 800] >>".to_vec(),
            b"<< /Type /Page /Parent 9 0 R >>".to_vec(),
        ),
    ] {
        let path = directory.join(name);
        let objects = [b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(), pages, page];
        fs::write(&path, build_pdf(&objects)).unwrap();
        let output = run(&path, "1", None, true);
        assert_eq!(output.status.code(), Some(2));
        assert_eq!(
            json(&output)["error"]["code"],
            "pdf-page-geometry-unsupported"
        );
    }
}
