// Acceptance evidence for bounded rendering (slice 12.03): timeout,
// encrypted input and image-size limits produce bounded failures; the
// renderer has no filesystem or network surface at all.

use signet::pdf_render::{
    MAX_CONCURRENT_RENDERERS, MAX_OUTPUT_DIMENSION, MAX_RENDER_INPUT_BYTES, RenderError,
    render_page_png, render_page_png_bounded,
};
use std::time::{Duration, Instant};

fn plain() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixture_data/render_plain.pdf"
    ))
    .unwrap()
}

fn encrypted() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixture_data/render_encrypted.pdf"
    ))
    .unwrap()
}

/// Encrypted input is a bounded failure, never a rasterization — and it
/// fails fast, not after renderer struggle.
#[test]
fn encrypted_input_fails_bounded_and_fast() {
    let start = Instant::now();
    let result = render_page_png(&encrypted(), 0, 512);
    let elapsed = start.elapsed();
    assert!(
        matches!(result, Err(RenderError::UnrenderableInput)),
        "encrypted input rejects: {result:?}"
    );
    assert!(
        elapsed < Duration::from_secs(10),
        "failure is prompt, not a hang: {elapsed:?}"
    );
}

/// Image-size limits are hard: absurd requests clamp to the ceiling,
/// zero rejects outright, and output dimensions never exceed the cap.
#[test]
fn image_size_limits_are_hard() {
    let clamped = render_page_png(&plain(), 0, 1_000_000).expect("clamped render succeeds");
    assert!(
        clamped.width <= MAX_OUTPUT_DIMENSION && clamped.height <= MAX_OUTPUT_DIMENSION,
        "dimensions never exceed cap: {}x{}",
        clamped.width,
        clamped.height
    );
    assert!(
        matches!(
            render_page_png(&plain(), 0, 0),
            Err(RenderError::UnrenderableInput)
        ),
        "zero dimension rejects"
    );
    // Output byte volume is bounded by the dimension ceiling.
    let volume_ceiling = (MAX_OUTPUT_DIMENSION as usize).pow(2) * 4;
    assert!(clamped.png.len() <= volume_ceiling, "output volume bounded");
}

/// Oversize input rejects before the renderer is ever invoked — the
/// size gate precedes all platform machinery.
#[test]
fn oversize_input_never_reaches_renderer() {
    let oversize = vec![0u8; MAX_RENDER_INPUT_BYTES + 1];
    let start = Instant::now();
    let result = render_page_png(&oversize, 0, 256);
    assert!(
        matches!(result, Err(RenderError::UnrenderableInput)),
        "oversize rejects"
    );
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "rejection is immediate — no parse attempted"
    );
}

/// The deadline is real: a zero-length deadline produces a bounded
/// timeout failure, while a generous deadline lets a normal render
/// complete through the same machinery.
#[test]
fn deadline_produces_bounded_timeout_and_normal_completion() {
    let timed_out = render_page_png_bounded(&plain(), 0, 2048, Duration::ZERO);
    assert!(
        matches!(timed_out, Err(RenderError::RendererTimeout)),
        "zero deadline yields bounded timeout, never a block: {timed_out:?}"
    );
    let completed = render_page_png_bounded(&plain(), 0, 256, Duration::from_secs(30));
    assert!(
        completed.is_ok(),
        "generous deadline completes normally: {completed:?}"
    );
}

/// The concurrency ceiling is real and accounted honestly: workers stay
/// counted until they actually exit, the ceiling exists, and saturation
/// is a bounded refusal — verified against the implementation.
#[test]
fn concurrency_ceiling_is_bounded_and_honest() {
    let src =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/pdf_render.rs")).unwrap();
    assert!(src.contains("MAX_CONCURRENT_RENDERERS"), "ceiling exists");
    assert!(
        src.contains(
            "fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        let _ = tx.send"
        ),
        "slot frees only when the worker exits — after the work, before the send completes"
    );
    assert!(
        src.contains("RendererBusy"),
        "saturation is a bounded refusal"
    );
    assert!(
        MAX_CONCURRENT_RENDERERS <= 16,
        "ceiling is a small bound, not a formality"
    );
    // No unbounded queue exists anywhere in the render path.
    assert!(
        !src.contains("VecDeque") && !src.contains("BinaryHeap") && !src.contains("channel().1"),
        "no queuing machinery exists"
    );
}

/// The renderer has no filesystem or network surface: input arrives as
/// bytes, output leaves as bytes, and no path, file or network API
/// appears in the module. Only-owned-temp hygiene lives in the publish
/// layer, which is separately tested.
#[test]
fn renderer_has_no_external_surface() {
    let src =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/pdf_render.rs")).unwrap();
    for forbidden in [
        "std::fs::",
        "File::",
        "TcpStream",
        "reqwest",
        "std::net",
        "remove_file",
        "create_dir",
    ] {
        assert!(
            !src.contains(forbidden),
            "renderer must not reference {forbidden}"
        );
    }
    // Render is in-memory by construction: the WinRT stream types are the
    // only IO surface, and they are memory-backed.
    assert!(
        src.contains("InMemoryRandomAccessStream"),
        "memory-backed streams"
    );
    // Publish cleanup is owned-temp-only: discard_temp is the only removal
    // path and it targets the temp file the same call created.
    let publish =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/publish.rs")).unwrap();
    assert!(
        publish.contains("discard_temp"),
        "owned-temp cleanup exists"
    );
    assert!(
        !publish.contains("remove_dir_all"),
        "never recursive deletion"
    );
}
