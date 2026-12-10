use crate::file_hash::MAX_INPUT_BYTES;
use crate::local_boundary::{BoundaryError, open_read_only_excluding_writers};
use lopdf::{
    DecompressError, Dictionary, Document, Error as LopdfError, LoadOptions, Object, Stream,
};
use std::{cell::Cell, fs::File, os::windows::fs::FileExt, path::Path};
pub const MAX_DECODED_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_DEPTH: usize = 64;
pub const MAX_OBJECTS: usize = 1_024;
const DECODE_LIMIT_FLAG: u8 = 1;
const DECODE_ERROR_FLAG: u8 = 2;
std::thread_local! {
    static OBJECT_STREAM_BUDGET: Cell<usize> = const { Cell::new(MAX_DECODED_BYTES) };
    static OBJECT_STREAM_ERRORS: Cell<u8> = const { Cell::new(0) };
    static ACCOUNT_OBJECT_STREAMS: Cell<bool> = const { Cell::new(false) };
}
#[derive(Debug)]
pub enum PdfParseError {
    Open(BoundaryError),
    InputReadFailed,
    InputTooLarge,
    Malformed,
    Unsupported,
    Encrypted,
    DecodeLimitExceeded,
    ParserLimitExceeded,
}
impl PdfParseError {
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Open(error) => error.reason,
            Self::InputReadFailed => "input-read-failed",
            Self::InputTooLarge => "input-exceeds-64-mib",
            Self::Malformed => "pdf-malformed",
            Self::Unsupported => "pdf-unsupported",
            Self::Encrypted => "pdf-encrypted-unsupported",
            Self::DecodeLimitExceeded => "pdf-decompressed-limit-exceeded",
            Self::ParserLimitExceeded => "pdf-parser-limit-exceeded",
        }
    }
}
pub struct PdfParseReport {
    pub byte_length: u64,
}
pub fn parse_path(path: &Path) -> Result<PdfParseReport, PdfParseError> {
    let file = open_read_only_excluding_writers(path).map_err(PdfParseError::Open)?;
    parse_bounded(&file)
}
fn parse_bounded(file: &File) -> Result<PdfParseReport, PdfParseError> {
    let bytes = read_bounded(file)?;
    if !supported_version(&bytes) {
        return Err(PdfParseError::Unsupported);
    }
    let end = bytes.iter().rposition(|byte| !byte.is_ascii_whitespace());
    if end.is_none_or(|end| !bytes[..=end].ends_with(b"%%EOF")) {
        return Err(PdfParseError::Malformed);
    }
    let probe = load(&bytes, false)?;
    reject_recovery_or_encryption(&probe)?;
    OBJECT_STREAM_BUDGET.with(|budget| budget.set(MAX_DECODED_BYTES));
    OBJECT_STREAM_ERRORS.with(|errors| errors.set(0));
    let document = load(&bytes, true)?;
    reject_recovery_or_encryption(&document)?;
    let flags = OBJECT_STREAM_ERRORS.with(Cell::get);
    if flags & DECODE_LIMIT_FLAG != 0 {
        return Err(PdfParseError::DecodeLimitExceeded);
    }
    if flags & DECODE_ERROR_FLAG != 0 {
        return Err(PdfParseError::Unsupported);
    }
    if document.objects.len() > MAX_OBJECTS {
        return Err(PdfParseError::ParserLimitExceeded);
    }
    let mut remaining = OBJECT_STREAM_BUDGET.with(Cell::get);
    for object in document.objects.values() {
        if object_depth(object) > MAX_DEPTH {
            return Err(PdfParseError::ParserLimitExceeded);
        }
        if let Object::Stream(stream) = object
            && !stream.dict.has_type(b"ObjStm")
        {
            let used = decode_stream(stream, remaining)?.len();
            remaining = remaining
                .checked_sub(used)
                .ok_or(PdfParseError::DecodeLimitExceeded)?;
        }
    }
    if document.get_pages().is_empty() {
        return Err(PdfParseError::Unsupported);
    }
    Ok(PdfParseReport {
        byte_length: bytes.len() as u64,
    })
}
fn load(bytes: &[u8], account: bool) -> Result<Document, PdfParseError> {
    ACCOUNT_OBJECT_STREAMS.with(|enabled| enabled.set(account));
    let options = LoadOptions {
        password: None,
        filter: Some(object_filter),
        strict: true,
        max_decompressed_size: Some(MAX_DECODED_BYTES),
        force_reconstruct: false,
    };
    Document::load_mem_with_options(bytes, options).map_err(load_error)
}
fn object_filter(id: (u32, u16), object: &mut Object) -> Option<((u32, u16), Object)> {
    if let Object::Stream(stream) = object
        && stream.dict.has_type(b"ObjStm")
    {
        if !ACCOUNT_OBJECT_STREAMS.with(Cell::get) {
            return None;
        }
        let remaining = OBJECT_STREAM_BUDGET.with(Cell::get);
        match decode_stream(stream, remaining) {
            Ok(content) => {
                let len = content.len();
                OBJECT_STREAM_BUDGET.with(|budget| budget.set(remaining - len));
                stream.set_plain_content(content);
            }
            Err(PdfParseError::DecodeLimitExceeded) => {
                OBJECT_STREAM_ERRORS.with(|errors| errors.set(errors.get() | DECODE_LIMIT_FLAG));
                return None;
            }
            Err(_) => {
                OBJECT_STREAM_ERRORS.with(|errors| errors.set(errors.get() | DECODE_ERROR_FLAG));
                return None;
            }
        }
    }
    Some((id, object.clone()))
}
fn decode_stream(stream: &Stream, remaining: usize) -> Result<Vec<u8>, PdfParseError> {
    let valid_filter = match stream.dict.get(b"Filter") {
        Err(_) => true,
        Ok(Object::Name(_)) => true,
        Ok(Object::Array(items)) => items.iter().all(|item| matches!(item, Object::Name(_))),
        _ => false,
    };
    if !valid_filter {
        return Err(PdfParseError::Unsupported);
    }
    match stream.decompressed_content_with_limit(remaining) {
        Ok(content) => Ok(content),
        Err(LopdfError::Decompress(DecompressError::MemoryLimitExceeded { .. })) => {
            Err(PdfParseError::DecodeLimitExceeded)
        }
        Err(_) => Err(PdfParseError::Unsupported),
    }
}
fn reject_recovery_or_encryption(document: &Document) -> Result<(), PdfParseError> {
    if document.xref_recovery.is_some() {
        return Err(PdfParseError::Malformed);
    }
    if document.was_encrypted()
        || document.is_encrypted()
        || document.trailer.get(b"Encrypt").is_ok()
    {
        return Err(PdfParseError::Encrypted);
    }
    Ok(())
}
fn load_error(error: LopdfError) -> PdfParseError {
    match error {
        LopdfError::InvalidPassword | LopdfError::Decryption(_) => PdfParseError::Encrypted,
        LopdfError::Decompress(DecompressError::MemoryLimitExceeded { .. }) => {
            PdfParseError::DecodeLimitExceeded
        }
        LopdfError::Parse(_) | LopdfError::Xref(_) => PdfParseError::Malformed,
        LopdfError::Unimplemented(_) => PdfParseError::Unsupported,
        _ => PdfParseError::Malformed,
    }
}
fn object_depth(object: &Object) -> usize {
    match object {
        Object::Array(items) => 1 + items.iter().map(object_depth).max().unwrap_or(0),
        Object::Dictionary(dictionary) => 1 + dictionary_depth(dictionary),
        Object::Stream(stream) => 1 + dictionary_depth(&stream.dict),
        _ => 0,
    }
}
fn dictionary_depth(dictionary: &Dictionary) -> usize {
    dictionary
        .iter()
        .map(|(_, object)| object_depth(object))
        .max()
        .unwrap_or(0)
}
fn read_bounded(file: &File) -> Result<Vec<u8>, PdfParseError> {
    let initial_length = file_length(file)?;
    if initial_length > MAX_INPUT_BYTES {
        return Err(PdfParseError::InputTooLarge);
    }
    let length = initial_length as usize;
    let mut bytes = vec![0; length];
    let mut offset = 0usize;
    while offset < length {
        let count = file
            .seek_read(&mut bytes[offset..], offset as u64)
            .map_err(|_| PdfParseError::InputReadFailed)?;
        if count == 0 {
            return Err(PdfParseError::InputReadFailed);
        }
        offset += count;
    }
    if file_length(file)? != initial_length {
        return Err(PdfParseError::InputReadFailed);
    }
    Ok(bytes)
}
fn file_length(file: &File) -> Result<u64, PdfParseError> {
    file.metadata()
        .map(|metadata| metadata.len())
        .map_err(|_| PdfParseError::InputReadFailed)
}
fn supported_version(bytes: &[u8]) -> bool {
    bytes.len() > 8
        && matches!(bytes[8], b'\r' | b'\n')
        && (bytes.starts_with(b"%PDF-2.0")
            || (bytes.starts_with(b"%PDF-1.") && bytes[7].is_ascii_digit() && bytes[7] < b'8'))
}
