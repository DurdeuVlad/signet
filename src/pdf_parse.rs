use crate::file_hash::MAX_INPUT_BYTES;
use crate::local_boundary::{BoundaryError, open_read_only_excluding_writers};
use lopdf::{
    DecompressError, Dictionary, Document, Error as LopdfError, LoadOptions, Object, Stream,
    decode_text_string,
};
use sha2::{Digest, Sha256};
use std::{cell::Cell, collections::HashSet, fs::File, os::windows::fs::FileExt, path::Path};
pub const MAX_DECODED_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_DEPTH: usize = 64;
pub const MAX_OBJECTS: usize = 1_024;
pub const MAX_BYTE_RANGE_VALUES: usize = 64;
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
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignatureFieldReport {
    pub name: Option<String>,
    pub filled: bool,
    pub byte_range: Option<Vec<u64>>,
    pub subfilter: Option<String>,
    pub signing_time: Option<String>,
    #[doc(hidden)]
    pub contents: Option<Vec<u8>>,
}
pub struct PdfParseReport {
    pub byte_length: u64,
    pub signature_state: &'static str,
    pub signature_fields: Vec<SignatureFieldReport>,
}
pub struct PdfInspection {
    pub sha256: String,
    pub byte_length: u64,
    pub parse: Result<PdfParseReport, PdfParseError>,
}
pub fn parse_path(path: &Path) -> Result<PdfParseReport, PdfParseError> {
    parse_bytes(&read_path(path)?).map(|(report, _)| report)
}
pub fn inspect_path(path: &Path) -> Result<PdfInspection, PdfParseError> {
    let bytes = read_path(path)?;
    let sha256 = format!("{:x}", Sha256::digest(&bytes));
    let byte_length = bytes.len() as u64;
    let parse = parse_bytes(&bytes).map(|(report, _)| report);
    Ok(PdfInspection {
        sha256,
        byte_length,
        parse,
    })
}
pub(crate) fn load_document(path: &Path) -> Result<(String, Document), PdfParseError> {
    let bytes = read_path(path)?;
    let sha256 = format!("{:x}", Sha256::digest(&bytes));
    parse_bytes(&bytes).map(|(_, document)| (sha256, document))
}
pub(crate) fn read_path(path: &Path) -> Result<Vec<u8>, PdfParseError> {
    let file = open_read_only_excluding_writers(path).map_err(PdfParseError::Open)?;
    read_bounded(&file)
}
pub(crate) fn parse_bytes(bytes: &[u8]) -> Result<(PdfParseReport, Document), PdfParseError> {
    if !supported_version(bytes) {
        return Err(PdfParseError::Unsupported);
    }
    let end = bytes.iter().rposition(|byte| !byte.is_ascii_whitespace());
    if end.is_none_or(|end| !bytes[..=end].ends_with(b"%%EOF")) {
        return Err(PdfParseError::Malformed);
    }
    let probe = load(bytes, false)?;
    reject_recovery_or_encryption(&probe)?;
    OBJECT_STREAM_BUDGET.with(|budget| budget.set(MAX_DECODED_BYTES));
    OBJECT_STREAM_ERRORS.with(|errors| errors.set(0));
    let document = load(bytes, true)?;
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
    let (signature_state, signature_fields) = signature_inventory(&document);
    Ok((
        PdfParseReport {
            byte_length: bytes.len() as u64,
            signature_state,
            signature_fields,
        },
        document,
    ))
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

fn signature_inventory(document: &Document) -> (&'static str, Vec<SignatureFieldReport>) {
    let Ok(fields) = collect_fields(document) else {
        return ("indeterminate", Vec::new());
    };
    let state = if fields.is_empty() {
        "unsigned"
    } else if fields.iter().any(|field| field.filled) {
        "filled-signature-fields"
    } else {
        "empty-signature-fields"
    };
    (state, fields)
}

fn collect_fields(document: &Document) -> Result<Vec<SignatureFieldReport>, ()> {
    let catalog = document.catalog().map_err(|_| ())?;
    let Ok(acroform_object) = catalog.get(b"AcroForm") else {
        return Ok(Vec::new());
    };
    let acroform = resolved(document, acroform_object)
        .and_then(|object| object.as_dict().ok())
        .ok_or(())?;
    let fields = resolved_entry(document, acroform, b"Fields")
        .ok_or(())?
        .as_array()
        .map_err(|_| ())?;
    let mut walk = FieldWalk {
        document,
        seen: HashSet::new(),
        fields: Vec::new(),
    };
    for field in fields {
        walk.walk(field.as_reference().map_err(|_| ())?, None, false, 0)?;
    }
    Ok(walk.fields)
}

struct FieldWalk<'a> {
    document: &'a Document,
    seen: HashSet<(u32, u16)>,
    fields: Vec<SignatureFieldReport>,
}

impl FieldWalk<'_> {
    fn walk(
        &mut self,
        id: (u32, u16),
        parent_name: Option<&str>,
        inherited_sig: bool,
        depth: usize,
    ) -> Result<(), ()> {
        if depth >= MAX_DEPTH || !self.seen.insert(id) {
            return Err(());
        }
        let dict = self
            .document
            .get_object(id)
            .and_then(Object::as_dict)
            .map_err(|_| ())?;
        let sig = if dict.has(b"FT") {
            name_entry(self.document, dict, b"FT").ok_or(())? == b"Sig"
        } else {
            inherited_sig
        };
        let mut name = parent_name.map(str::to_owned);
        if dict.has(b"T") {
            let part = text_entry(self.document, dict, b"T").ok_or(())?;
            let qualified = name.get_or_insert_with(String::new);
            if qualified.len() + part.len() >= crate::output_safety::MAX_DISPLAY_CHARS {
                return Err(());
            }
            if !qualified.is_empty() {
                qualified.push('.');
            }
            qualified.push_str(&part);
        }
        let mut field_children = 0usize;
        if let Ok(kids_object) = dict.get(b"Kids") {
            let kids = resolved(self.document, kids_object)
                .and_then(|object| object.as_array().ok())
                .ok_or(())?;
            for kid in kids {
                let kid_id = kid.as_reference().map_err(|_| ())?;
                if widget_without_field_keys(self.document, kid_id) {
                    continue;
                }
                field_children += 1;
                self.walk(kid_id, name.as_deref(), sig, depth + 1)?;
            }
        }
        if sig && field_children == 0 {
            self.fields
                .push(signature_field(self.document, dict, name)?);
        }
        Ok(())
    }
}

fn widget_without_field_keys(document: &Document, id: (u32, u16)) -> bool {
    let Ok(dict) = document.get_object(id).and_then(Object::as_dict) else {
        return false;
    };
    name_entry(document, dict, b"Subtype") == Some(b"Widget")
        && !dict.has(b"T")
        && !dict.has(b"FT")
        && !dict.has(b"V")
        && !dict.has(b"Kids")
}

fn signature_field(
    document: &Document,
    dict: &Dictionary,
    name: Option<String>,
) -> Result<SignatureFieldReport, ()> {
    let mut report = SignatureFieldReport {
        name,
        filled: false,
        byte_range: None,
        subfilter: None,
        signing_time: None,
        contents: None,
    };
    if let Ok(value) = dict.get(b"V") {
        let signature = resolved(document, value)
            .and_then(|object| object.as_dict().ok())
            .ok_or(())?;
        report.filled = true;
        report.byte_range = byte_range_entry(document, signature)?;
        report.subfilter = name_entry(document, signature, b"SubFilter")
            .and_then(|name| std::str::from_utf8(name).ok())
            .map(str::to_string);
        report.signing_time = text_entry(document, signature, b"M");
        report.contents = match resolved_entry(document, signature, b"Contents") {
            Some(Object::String(bytes, _)) => Some(bytes.clone()),
            _ => None,
        };
        if (signature.has(b"SubFilter") && report.subfilter.is_none())
            || (signature.has(b"M") && report.signing_time.is_none())
            || (signature.has(b"Contents") && report.contents.is_none())
        {
            return Err(());
        }
    }
    Ok(report)
}

fn resolved<'a>(document: &'a Document, object: &'a Object) -> Option<&'a Object> {
    document.dereference(object).ok().map(|(_, object)| object)
}
fn resolved_entry<'a>(
    document: &'a Document,
    dict: &'a Dictionary,
    key: &[u8],
) -> Option<&'a Object> {
    dict.get(key)
        .ok()
        .and_then(|object| resolved(document, object))
}
fn name_entry<'a>(document: &'a Document, dict: &'a Dictionary, key: &[u8]) -> Option<&'a [u8]> {
    resolved_entry(document, dict, key).and_then(|object| object.as_name().ok())
}
fn text_entry(document: &Document, dict: &Dictionary, key: &[u8]) -> Option<String> {
    resolved_entry(document, dict, key).and_then(|object| decode_text_string(object).ok())
}
fn byte_range_entry(document: &Document, dict: &Dictionary) -> Result<Option<Vec<u64>>, ()> {
    let Some(object) = resolved_entry(document, dict, b"ByteRange") else {
        return Ok(None);
    };
    let array = object.as_array().map_err(|_| ())?;
    if array.is_empty() || array.len() % 2 != 0 || array.len() > MAX_BYTE_RANGE_VALUES {
        return Err(());
    }
    let range = array
        .iter()
        .map(|item| {
            let value = resolved(document, item)
                .and_then(|object| object.as_i64().ok())
                .ok_or(())?;
            u64::try_from(value).map_err(|_| ())
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Some(range))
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
