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

#[derive(Debug)]
pub enum RenderError {
    /// Malformed, encrypted or unparsable input — the document did not
    /// load, or its page could not be obtained.
    UnrenderableInput,
    /// The requested page does not exist.
    UnsupportedPage,
    /// The operating-system renderer or image pipeline failed.
    RendererFailed,
    /// Rendering did not complete within the bounding timeout. The input
    /// is already size-capped, so this indicates renderer pathology; the
    /// failure is bounded and no partial artifact can exist because output
    /// bytes are produced only on completion.
    Timeout,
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
    render_page_png_bounded(bytes, page_index, max_dimension, RENDER_TIMEOUT)
}

/// Hard ceiling on wall-clock rendering time. Input bytes are already
/// capped, so a renderer exceeding this bound is pathological; the caller
/// observes a bounded failure rather than an unbounded wait.
pub const RENDER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Render with an explicit timeout bound: the rasterization runs on a
/// worker thread and the caller joins it for at most `timeout`. On timeout
/// the failure is bounded — output bytes exist only on completion, so no
/// partial artifact is possible; the abandoned worker is itself
/// input-size-bounded and cannot run indefinitely in practice. WinRT
/// objects never cross the thread boundary: only the input byte copy and
/// the plain result structure do.
pub fn render_page_png_bounded(
    bytes: &[u8],
    page_index: u32,
    max_dimension: u32,
    timeout: std::time::Duration,
) -> Result<RenderedPage, RenderError> {
    let input = bytes.to_vec();
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = sender.send(render_page_png_inner(&input, page_index, max_dimension));
    });
    match receiver.recv_timeout(timeout) {
        Ok(result) => result,
        Err(_) => Err(RenderError::Timeout),
    }
}

fn render_page_png_inner(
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
