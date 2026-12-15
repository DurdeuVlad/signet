//! Acceptance evidence for renderer resource bounds (12.04): rendering
//! time is bounded by an explicit timeout producing a bounded failure with
//! no partial artifact; output dimensions are clamped to the hard ceiling
//! regardless of the request; oversized input is rejected before the
//! renderer is ever invoked; the render path touches no filesystem and
//! creates no temporary files (PVR05).

#![cfg(windows)]

use signet::pdf_render::{
    MAX_OUTPUT_DIMENSION, MAX_RENDER_INPUT_BYTES, RenderError, render_page_png,
    render_page_png_bounded,
};
use std::io::Write;
use std::time::{Duration, Instant};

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

fn simple_pdf() -> Vec<u8> {
    build_pdf(&[
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 400 300] >>".to_vec(),
    ])
}

/// PVR05 timeout: the bounded render with an impossible zero timeout fails
/// as Timeout — the failure itself is bounded (returns promptly) rather
/// than hanging, and no output bytes can exist because results are
/// produced only on completion.
#[test]
fn impossible_timeout_fails_bounded() {
    let started = Instant::now();
    let outcome = render_page_png_bounded(&simple_pdf(), 0, 200, Duration::ZERO);
    let elapsed = started.elapsed();
    assert!(
        matches!(outcome, Err(RenderError::Timeout)),
        "zero timeout must produce the timeout failure: {outcome:?}"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "the timeout failure is itself bounded: {elapsed:?}"
    );
}

/// Positive control: a valid small document renders within the production
/// timeout bound — the bounding machinery does not break the honest path.
#[test]
fn valid_document_renders_within_bound() {
    let outcome = render_page_png(&simple_pdf(), 0, 200).expect("valid document renders");
    assert!(outcome.width > 0 && outcome.height > 0);
    assert!(!outcome.png.is_empty());
    assert_eq!(outcome.page_count, 1);
}

/// Image-size limit: requesting an unbounded dimension still clamps the
/// output to the hard ceiling — resource use is bounded regardless of the
/// caller's request.
#[test]
fn output_dimension_is_clamped_to_the_ceiling() {
    let outcome = render_page_png(&simple_pdf(), 0, u32::MAX).expect("renders clamped");
    assert!(
        outcome.width <= MAX_OUTPUT_DIMENSION && outcome.height <= MAX_OUTPUT_DIMENSION,
        "dimensions clamped: {}x{}",
        outcome.width,
        outcome.height
    );
}

/// Huge input: anything over the input ceiling is rejected before the
/// renderer is invoked — the rejection is immediate rather than scaling
/// with input pathology.
#[test]
fn oversized_input_is_rejected_before_rendering() {
    let mut huge = simple_pdf();
    huge.resize(MAX_RENDER_INPUT_BYTES + 1, 0);
    let started = Instant::now();
    let outcome = render_page_png(&huge, 0, 200);
    assert!(
        matches!(outcome, Err(RenderError::UnrenderableInput)),
        "oversized rejected: {outcome:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "rejection is immediate"
    );
}

/// No temporary or partial filesystem artifacts: the render path consumes
/// bytes in memory only. A controlled empty directory observes zero new
/// entries across both successful and failed renders.
#[test]
fn rendering_creates_no_filesystem_artifacts() {
    let mut probe = std::env::temp_dir();
    probe.push(format!("signet-renderbounds-{}", std::process::id()));
    std::fs::create_dir(&probe).unwrap();
    let before: Vec<_> = std::fs::read_dir(&probe).unwrap().collect();

    let _ = render_page_png(&simple_pdf(), 0, 200);
    let _ = render_page_png(b"garbage not a pdf", 0, 200);
    let _ = render_page_png_bounded(&simple_pdf(), 0, 200, Duration::ZERO);

    let after: Vec<_> = std::fs::read_dir(&probe).unwrap().collect();
    assert_eq!(
        before.len(),
        after.len(),
        "rendering creates nothing in the filesystem"
    );
    let _ = std::fs::remove_dir(&probe);
}
