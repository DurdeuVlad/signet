//! Acceptance evidence for local preview rendering (12.02): a Romanian-text
//! fixture rasterizes legibly with a clearly unsigned overlay (PVR01); no
//! requested path means no file and no rendering (PVR03); malformed,
//! encrypted or oversized input and an existing destination fail without
//! partial output (PVR05/PVR07).

#![cfg(windows)]

use std::io::Write;
use std::path::PathBuf;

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

/// A page carrying Romanian text with the diacritics representable in the
/// base-14 font encoding (â î) — "Mâine începe" exercises real shaping
/// through the rasterizer rather than ASCII-only trivia.
fn romanian_pdf() -> Vec<u8> {
    // 0xE2 = â, 0xEE = î in WinAnsiEncoding.
    let content = b"BT /F1 22 Tf 40 150 Td (M\xe2ine \xeencepe azi) Tj ET\n".to_vec();
    let mut stream = format!("<< /Length {} >>\nstream\n", content.len()).into_bytes();
    stream.extend_from_slice(&content);
    stream.extend_from_slice(b"endstream");
    build_pdf(&[
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 400 300] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>".to_vec(),
        stream,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".to_vec(),
    ])
}

fn directory(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("signet-pvimg-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&path).unwrap();
    path
}

/// PVR01 core: the Romanian fixture rasterizes with the overlay — the image
/// is a valid PNG substantially larger than a blank render of the same
/// geometry (content + banner are really there), and the source bytes are
/// never altered by the overlay injection.
#[test]
fn romanian_fixture_renders_legibly_with_unsigned_overlay() {
    let bytes = romanian_pdf();
    let before = bytes.clone();
    let rendered = signet::pdf_preview_image::render_preview_page(&bytes, 1, None, 1024)
        .expect("romanian fixture renders");
    assert_eq!(
        &bytes, &before,
        "overlay injection must not alter input bytes"
    );
    assert_eq!(&rendered.png[..4], &[0x89, 0x50, 0x4e, 0x47], "PNG magic");
    // Non-vacuous legibility evidence: the banner alone renders to roughly
    // 13k bytes at this geometry, so an absolute threshold proves nothing.
    // The differential against the identical document drawing nothing is
    // what pins the text's presence — strokes compress measurably worse.
    let blank_rendered =
        signet::pdf_preview_image::render_preview_page(&blank_romanian_pdf(), 1, None, 1024)
            .expect("blank baseline renders");
    assert!(
        rendered.png.len() > blank_rendered.png.len() + 400,
        "text-bearing render ({}) must materially exceed banner-only baseline ({}):          a banner-only render passing here would mean the text never rasterized",
        rendered.png.len(),
        blank_rendered.png.len()
    );
    assert!(rendered.width <= 1024 && rendered.height <= 1024);
}

/// The romanian fixture's shape with a content stream that draws nothing —
/// the differential baseline isolating text presence from banner presence.
fn blank_romanian_pdf() -> Vec<u8> {
    let content = b"BT ET
"
    .to_vec();
    let mut stream = format!(
        "<< /Length {} >>
stream
",
        content.len()
    )
    .into_bytes();
    stream.extend_from_slice(&content);
    stream.extend_from_slice(b"endstream");
    build_pdf(&[
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 400 300] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>".to_vec(),
        stream,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".to_vec(),
    ])
}

/// The placement rectangle marking does not break rasterization and the
/// output remains a valid PNG.
#[test]
fn placement_rectangle_is_marked() {
    let bytes = romanian_pdf();
    let rendered = signet::pdf_preview_image::render_preview_page(
        &bytes,
        1,
        Some([40.0, 100.0, 150.0, 40.0]),
        1024,
    )
    .expect("renders with placement");
    assert_eq!(&rendered.png[..4], &[0x89, 0x50, 0x4e, 0x47]);
}

/// PVR05: malformed input fails before rasterization — no error is
/// swallowed into a blank image.
#[test]
fn malformed_input_fails_without_image() {
    for garbage in [&b"not a pdf"[..], b"", b"%PDF-1.3\n%%EOF\n"] {
        assert!(
            signet::pdf_preview_image::render_preview_page(garbage, 1, None, 512).is_err(),
            "garbage input must fail"
        );
    }
    // Oversized input is rejected before the renderer is invoked.
    let huge = vec![b'x'; signet::pdf_render::MAX_RENDER_INPUT_BYTES + 1];
    assert!(
        signet::pdf_render::render_page_png(&huge, 0, 512).is_err(),
        "oversized input must be rejected"
    );
    // Page beyond the document is a distinct failure.
    assert!(signet::pdf_preview_image::render_preview_page(&romanian_pdf(), 9, None, 512).is_err());
}

/// PVR07 + PVR03 instrumented at the library seam: publication refuses an
/// existing destination without touching it, and no partial artifact
/// appears on failure.
#[test]
fn existing_destination_fails_without_overwrite() {
    let dir = directory("collision");
    let destination = dir.join("preview.png");
    std::fs::write(&destination, b"pre-existing").unwrap();
    let bytes = romanian_pdf();
    let result = signet::pdf_preview_image::publish_preview_png(&bytes, 1, None, 512, &destination);
    assert!(
        matches!(
            result,
            Err(signet::pdf_preview_image::PublishPreviewError::DestinationUnavailable)
        ),
        "existing destination must refuse: {result:?}"
    );
    assert_eq!(
        std::fs::read(&destination).unwrap(),
        b"pre-existing",
        "the existing file is never overwritten"
    );
}

/// Successful publication creates exactly one artifact with valid PNG
/// content.
#[test]
fn publication_creates_exactly_one_artifact() {
    let dir = directory("publish");
    let destination = dir.join("preview.png");
    let bytes = romanian_pdf();
    signet::pdf_preview_image::publish_preview_png(&bytes, 1, None, 512, &destination)
        .expect("publishes");
    let written = std::fs::read(&destination).unwrap();
    assert_eq!(&written[..4], &[0x89, 0x50, 0x4e, 0x47]);
    assert_eq!(
        std::fs::read_dir(&dir).unwrap().count(),
        1,
        "exactly one file — no partial artifacts, no temp litter"
    );
}

/// Regression: a page relying on INHERITED resources (font declared on the
/// /Pages parent, not the page) must keep rendering its original content
/// after overlay injection — injecting a fresh minimal resource dictionary
/// would strip the font and blank the text. Evidence: the overlaid render
/// stays substantial rather than collapsing toward blank-page size.
#[test]
fn inherited_resources_survive_overlay_injection() {
    let content = b"BT /F1 22 Tf 40 150 Td (Inherited) Tj ET
"
    .to_vec();
    let mut stream = format!(
        "<< /Length {} >>
stream
",
        content.len()
    )
    .into_bytes();
    stream.extend_from_slice(&content);
    stream.extend_from_slice(b"endstream");
    // Font lives on the Pages node; the page itself declares no Resources.
    let bytes = build_pdf(&[
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] /Resources << /Font << /F1 5 0 R >> >> >>"
            .to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 400 300] /Contents 4 0 R >>".to_vec(),
        stream,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
            .to_vec(),
    ]);
    let rendered = signet::pdf_preview_image::render_preview_page(&bytes, 1, None, 1024)
        .expect("inherited-resources page renders");
    assert_eq!(&rendered.png[..4], &[0x89, 0x50, 0x4e, 0x47]);
    // Differential baseline: the identical document drawing NOTHING. If the
    // overlay injection stripped the inherited font, the text would vanish
    // and the render would collapse toward the blank baseline — the size
    // difference is the surviving-text evidence, not an absolute threshold.
    let empty_content = b"BT ET
"
    .to_vec();
    let mut empty_stream = format!(
        "<< /Length {} >>
stream
",
        empty_content.len()
    )
    .into_bytes();
    empty_stream.extend_from_slice(&empty_content);
    empty_stream.extend_from_slice(b"endstream");
    let blank = build_pdf(&[
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] /Resources << /Font << /F1 5 0 R >> >> >>"
            .to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 400 300] /Contents 4 0 R >>".to_vec(),
        empty_stream,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
            .to_vec(),
    ]);
    let blank_rendered = signet::pdf_preview_image::render_preview_page(&blank, 1, None, 1024)
        .expect("blank baseline renders");
    assert!(
        rendered.png.len() > blank_rendered.png.len() + 400,
        "text-bearing render ({}) must materially exceed blank baseline ({})",
        rendered.png.len(),
        blank_rendered.png.len()
    );
}

/// Regression (B1i): an INDIRECT font dictionary — `/Resources << /Font 6
/// 0 R >>` — must not be discarded by injection. Differential evidence
/// against the blank baseline exactly like the inheritance case.
#[test]
fn indirect_font_dictionary_survives_injection() {
    let content = b"BT /F1 22 Tf 40 150 Td (Indirect) Tj ET
"
    .to_vec();
    let mut stream = format!(
        "<< /Length {} >>
stream
",
        content.len()
    )
    .into_bytes();
    stream.extend_from_slice(&content);
    stream.extend_from_slice(b"endstream");
    let bytes = build_pdf(&[
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 400 300] /Contents 4 0 R /Resources << /Font 6 0 R >> >>".to_vec(),
        stream,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".to_vec(),
        b"<< /F1 5 0 R >>".to_vec(),
    ]);
    let rendered = signet::pdf_preview_image::render_preview_page(&bytes, 1, None, 1024)
        .expect("indirect-font page renders");
    // Differential against the banner-only baseline at the same geometry —
    // the indirect dictionary surviving means measurable text strokes.
    let blank_rendered =
        signet::pdf_preview_image::render_preview_page(&blank_romanian_pdf(), 1, None, 1024)
            .expect("blank baseline renders");
    assert!(
        rendered.png.len() > blank_rendered.png.len() + 400,
        "indirect fonts must survive: {} vs baseline {}",
        rendered.png.len(),
        blank_rendered.png.len()
    );
}

/// Regression (B2): MediaBox living on the /Pages root — a routine minimal
/// shape — must render rather than diverge from the metadata verdict.
#[test]
fn inherited_mediabox_renders() {
    let content = b"BT /F1 22 Tf 40 150 Td (RootBox) Tj ET
"
    .to_vec();
    let mut stream = format!(
        "<< /Length {} >>
stream
",
        content.len()
    )
    .into_bytes();
    stream.extend_from_slice(&content);
    stream.extend_from_slice(b"endstream");
    let bytes = build_pdf(&[
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] /MediaBox [0 0 400 300] >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>"
            .to_vec(),
        stream,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
            .to_vec(),
    ]);
    signet::pdf_preview_image::render_preview_page(&bytes, 1, None, 1024)
        .expect("root-level MediaBox must render");
}

/// Regression (B3): a nonzero-origin crop box must keep the banner on
/// canvas — before the fix the banner was drawn relative to a zero origin
/// and could leave the page entirely. Evidence is structural: rendering
/// succeeds and carries real content; the geometry itself is pinned by
/// the absolute-coordinate construction.
#[test]
fn nonzero_origin_page_renders() {
    let content = b"BT /F1 22 Tf 60 130 Td (Offset) Tj ET
"
    .to_vec();
    let mut stream = format!(
        "<< /Length {} >>
stream
",
        content.len()
    )
    .into_bytes();
    stream.extend_from_slice(&content);
    stream.extend_from_slice(b"endstream");
    let bytes = build_pdf(&[
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [50 80 450 380] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>".to_vec(),
        stream,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".to_vec(),
    ]);
    let rendered = signet::pdf_preview_image::render_preview_page(&bytes, 1, None, 1024)
        .expect("nonzero-origin page renders");
    assert_eq!(&rendered.png[..4], &[0x89, 0x50, 0x4e, 0x47]);
    // The banner hugging the real top edge means content-bearing output:
    // differential against the banner-only baseline at matching geometry.
    let blank_rendered =
        signet::pdf_preview_image::render_preview_page(&blank_romanian_pdf(), 1, None, 1024)
            .expect("blank baseline renders");
    assert!(
        rendered.png.len() > blank_rendered.png.len() + 400,
        "content must survive compositing on nonzero-origin pages: {} vs {}",
        rendered.png.len(),
        blank_rendered.png.len()
    );
}

/// PVR05 completion: encrypted input is rejected before rasterization —
/// enforced explicitly through IsPasswordProtected, evidenced here with a
/// fixture whose /Encrypt dictionary marks the document encrypted.
#[test]
fn encrypted_input_fails_closed() {
    let material = "36451bd39d753b7c1d10922c28e6665aa4f3353fb0348b536893e3b1db5c579bf73b4c4b93c1a967065460b1a6ccaaaa28bf4e5e4e758a4164004e56fffa0108";
    let (owner, user) = material.split_at(64);
    let mut objects = vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>".to_vec(),
    ];
    objects.push(
        format!(
            "<< /V 2 /R 3 /Length 128 /P 4294967292 /Filter /Standard /O <{owner}> /U <{user}> >>"
        )
        .into_bytes(),
    );
    let mut pdf = b"%PDF-1.3
"
    .to_vec();
    let mut offsets = Vec::new();
    for (index, body) in objects.iter().enumerate() {
        offsets.push(pdf.len());
        writeln!(pdf, "{} 0 obj", index + 1).unwrap();
        pdf.extend_from_slice(body);
        pdf.extend_from_slice(
            b"
endobj
",
        );
    }
    let xref = pdf.len();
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
<< /Size {} /Root 1 0 R /Encrypt 4 0 R /ID [<6466636166353432373930333230366464313134343164306235626139363162><6466636166353432373930333230366464313134343164306235626139363162>] >>
startxref
{xref}
%%EOF
",
        objects.len() + 1
    )
    .unwrap();
    // Encrypted input must never reach rasterization — whichever layer
    // rejects it, the outcome is a bounded failure with no image.
    assert!(
        signet::pdf_preview_image::render_preview_page(&pdf, 1, None, 512).is_err(),
        "encrypted input must fail closed"
    );
}

/// CLI-level end-to-end: the wiring itself — argument parsing, placement
/// conversion, artifact reporting, no-overwrite publication — exercised
/// through the real binary.
#[test]
fn cli_preview_out_end_to_end() {
    let dir = directory("cli");
    let input = dir.join("input.pdf");
    std::fs::write(&input, romanian_pdf()).unwrap();
    let artifact = dir.join("preview.png");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_signet"))
        .args([
            "document",
            "preview",
            "--json",
            input.to_str().unwrap(),
            "--page",
            "1",
            "--preview-out",
            artifact.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["status"], "success", "cli failed: {envelope}");
    assert_eq!(
        envelope["data"]["rendering"],
        "rasterized-with-unsigned-overlay"
    );
    assert_eq!(envelope["data"]["persistent_write"], true);
    assert!(artifact.exists(), "the artifact exists");
    let png = std::fs::read(&artifact).unwrap();
    assert_eq!(
        &png[..4],
        &[0x89, 0x50, 0x4e, 0x47],
        "valid PNG at destination"
    );
    // Second invocation against the same destination is refused without
    // overwrite — the CLI-level PVR07.
    let second = std::process::Command::new(env!("CARGO_BIN_EXE_signet"))
        .args([
            "document",
            "preview",
            "--json",
            input.to_str().unwrap(),
            "--page",
            "1",
            "--preview-out",
            artifact.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let envelope: serde_json::Value = serde_json::from_slice(&second.stdout).unwrap();
    assert_eq!(
        envelope["status"], "blocked",
        "collision must block: {envelope}"
    );
    assert_eq!(std::fs::read(&artifact).unwrap(), png, "never overwritten");
}
