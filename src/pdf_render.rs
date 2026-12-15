//! Bounded local PDF page rasterization through the Windows in-box
//! `Windows.Data.Pdf` renderer — no executable ships with the project, the
//! renderer is a documented operating-system component.
//!
//! Honest boundary: the renderer is Microsoft's in-box component. It does
//! not execute PDF JavaScript actions or fetch external resources — it is a
//! rasterizer without an action engine — but this build does not sandbox it
//! beyond that, and perfect rendering parity with any other reader is never
//! claimed. Rendering time is bounded indirectly: input bytes are capped by
//! the caller, output dimensions are capped here, and malformed or
//! password-protected input fails before rasterization.

#![cfg(windows)]

use windows::Data::Pdf::PdfDocument;
use windows::Storage::Streams::{DataReader, DataWriter, InMemoryRandomAccessStream};

/// Hard ceiling on either output dimension, in pixels.
pub const MAX_OUTPUT_DIMENSION: u32 = 2048;
/// Hard ceiling on input bytes the renderer will accept at all. Complex
/// pathology correlates with input size; anything larger is rejected
/// before the renderer is ever invoked.
pub const MAX_RENDER_INPUT_BYTES: usize = 8 * 1024 * 1024;
/// Hard ceiling on concurrently resident render workers. A worker stays
/// counted until it actually exits the operating-system renderer, so a
/// caller-visible timeout does not free the slot early — residency is
/// accounted honestly, not optimistically.
pub const MAX_CONCURRENT_RENDERERS: u32 = 4;

static IN_FLIGHT_RENDERERS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

#[derive(Debug)]
pub enum RenderError {
    /// Malformed, encrypted or unparsable input — the document did not
    /// load, or its page could not be obtained.
    UnrenderableInput,
    /// The requested page does not exist.
    UnsupportedPage,
    /// The operating-system renderer or image pipeline failed.
    RendererFailed,
    /// The render did not complete inside its deadline. The worker may
    /// remain resident inside the operating-system renderer afterwards;
    /// it holds only its own copy of the input bytes and cannot touch the
    /// filesystem, and it stays counted against the concurrency ceiling
    /// until it actually exits.
    RendererTimeout,
    /// The concurrency ceiling is saturated by still-resident workers —
    /// a bounded refusal, never a queue.
    RendererBusy,
}

#[derive(Debug)]
pub struct RenderedPage {
    /// PNG-encoded image bytes as produced by the platform renderer.
    pub png: Vec<u8>,
    pub width: u32,
    pub height: u32,
    /// Total page count of the source document.
    pub page_count: u32,
}

/// Render `page_index` (0-based) of the given document bytes into a PNG
/// whose longest side is at most `max_dimension` pixels, preserving the
/// page's aspect ratio. Input is consumed from memory — the renderer never
/// touches the filesystem path, so the bytes rasterized are exactly the
/// bytes the caller validated.
pub fn render_page_png(
    bytes: &[u8],
    page_index: u32,
    max_dimension: u32,
) -> Result<RenderedPage, RenderError> {
    if bytes.len() > MAX_RENDER_INPUT_BYTES || max_dimension == 0 {
        return Err(RenderError::UnrenderableInput);
    }
    let max_dimension = max_dimension.min(MAX_OUTPUT_DIMENSION);
    // Copy the validated bytes into an in-memory WinRT stream: the document
    // is loaded from memory, never re-read from a path.
    let source = InMemoryRandomAccessStream::new().map_err(|_| RenderError::RendererFailed)?;
    {
        let output = source
            .GetOutputStreamAt(0)
            .map_err(|_| RenderError::RendererFailed)?;
        let writer =
            DataWriter::CreateDataWriter(&output).map_err(|_| RenderError::RendererFailed)?;
        writer
            .WriteBytes(bytes)
            .map_err(|_| RenderError::RendererFailed)?;
        let stored = writer
            .StoreAsync()
            .map_err(|_| RenderError::RendererFailed)?
            .join()
            .map_err(|_| RenderError::RendererFailed)?;
        if stored as usize != bytes.len() {
            // The bytes handed to the renderer must be exactly the bytes the
            // caller validated — a partial commit fails closed.
            return Err(RenderError::RendererFailed);
        }
        writer
            .DetachStream()
            .map_err(|_| RenderError::RendererFailed)?;
    }
    let document = PdfDocument::LoadFromStreamAsync(&source)
        .map_err(|_| RenderError::UnrenderableInput)?
        .join()
        .map_err(|_| RenderError::UnrenderableInput)?;
    if document
        .IsPasswordProtected()
        .map_err(|_| RenderError::RendererFailed)?
    {
        // Encrypted input is rejected, never rasterized — the spec-mandated
        // fail-closed behavior, enforced explicitly rather than assumed
        // from load failure.
        return Err(RenderError::UnrenderableInput);
    }
    let page_count = document
        .PageCount()
        .map_err(|_| RenderError::RendererFailed)?;
    if page_index >= page_count {
        return Err(RenderError::UnsupportedPage);
    }
    let page = document
        .GetPage(page_index)
        .map_err(|_| RenderError::UnsupportedPage)?;
    let size = page.Size().map_err(|_| RenderError::RendererFailed)?;
    if !(size.Width.is_finite() && size.Height.is_finite())
        || size.Width <= 0.0
        || size.Height <= 0.0
    {
        return Err(RenderError::UnrenderableInput);
    }
    let longest = size.Width.max(size.Height);
    // Fit the longest side to the dimension cap, preserving aspect ratio;
    // never upscale absurdly small pages beyond a factor of four.
    let scale = (max_dimension as f32 / longest).min(4.0);
    let width = ((size.Width * scale).round() as u32).clamp(1, MAX_OUTPUT_DIMENSION);
    let height = ((size.Height * scale).round() as u32).clamp(1, MAX_OUTPUT_DIMENSION);
    let options =
        windows::Data::Pdf::PdfPageRenderOptions::new().map_err(|_| RenderError::RendererFailed)?;
    options
        .SetDestinationWidth(width)
        .map_err(|_| RenderError::RendererFailed)?;
    options
        .SetDestinationHeight(height)
        .map_err(|_| RenderError::RendererFailed)?;
    let stream = InMemoryRandomAccessStream::new().map_err(|_| RenderError::RendererFailed)?;
    page.RenderWithOptionsToStreamAsync(&stream, &options)
        .map_err(|_| RenderError::RendererFailed)?
        .join()
        .map_err(|_| RenderError::RendererFailed)?;
    let length = stream.Size().map_err(|_| RenderError::RendererFailed)?;
    if length == 0 || length > (MAX_OUTPUT_DIMENSION as u64).pow(2) * 4 {
        return Err(RenderError::RendererFailed);
    }
    let input = stream
        .GetInputStreamAt(0)
        .map_err(|_| RenderError::RendererFailed)?;
    let reader = DataReader::CreateDataReader(&input).map_err(|_| RenderError::RendererFailed)?;
    let loaded = reader
        .LoadAsync(length as u32)
        .map_err(|_| RenderError::RendererFailed)?
        .join()
        .map_err(|_| RenderError::RendererFailed)?;
    if loaded as u64 != length {
        return Err(RenderError::RendererFailed);
    }
    let mut png = vec![0u8; length as usize];
    reader
        .ReadBytes(&mut png)
        .map_err(|_| RenderError::RendererFailed)?;
    page.Close().map_err(|_| RenderError::RendererFailed)?;
    Ok(RenderedPage {
        png,
        width,
        height,
        page_count,
    })
}

/// Render with a caller-visible deadline and an honest concurrency
/// ceiling. The render itself is unchanged — the same validation,
/// clamping and fail-closed ordering apply — but the caller is never
/// blocked longer than `deadline`: a slow or stuck render becomes a
/// bounded `RendererTimeout` failure. A saturating burst becomes a
/// bounded `RendererBusy` refusal — never an unbounded queue.
///
/// Residual honesty: a timed-out worker cannot be cancelled portably
/// (the in-box renderer exposes no cooperative cancellation surface
/// through this API shape), so it may remain resident inside the
/// operating system renderer. It owns only its private copy of the
/// input bytes, performs no filesystem or network operations, and is
/// counted against MAX_CONCURRENT_RENDERERS until it exits — resource
/// use is bounded by that ceiling even under adversarial repetition.
pub fn render_page_png_bounded(
    bytes: &[u8],
    page_index: u32,
    max_dimension: u32,
    deadline: std::time::Duration,
) -> Result<RenderedPage, RenderError> {
    let resident = IN_FLIGHT_RENDERERS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    if resident >= MAX_CONCURRENT_RENDERERS {
        IN_FLIGHT_RENDERERS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        return Err(RenderError::RendererBusy);
    }
    let owned = bytes.to_vec();
    let (tx, rx) = std::sync::mpsc::channel();
    let spawn = std::thread::Builder::new().spawn(move || {
        let result = render_page_png(&owned, page_index, max_dimension);
        // The slot frees only when the worker actually leaves the renderer,
        // regardless of whether the caller is still waiting.
        IN_FLIGHT_RENDERERS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        let _ = tx.send(result);
    });
    if spawn.is_err() {
        IN_FLIGHT_RENDERERS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        return Err(RenderError::RendererFailed);
    }
    match rx.recv_timeout(deadline) {
        Ok(result) => result,
        Err(_) => Err(RenderError::RendererTimeout),
    }
}
