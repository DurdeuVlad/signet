//! Incremental signature revision writer (02.03): appends a new revision
//! carrying an invisible signature field and signature dictionary with a
//! fixed-size zeroed /Contents hole. The original bytes are preserved
//! verbatim — an incremental update never rewrites any prior byte — and
//! the whole revision is covered by the byte range. CMS embedding is a
//! pure in-memory patch of the hole; the output file is written exactly
//! once through the no-overwrite publish path.
//!
//! Serialization is hand-built rather than delegated to lopdf because
//! byte-range signing requires exact control over where every byte
//! lands. lopdf is used only for reading the source document's trailer,
//! catalog and object layout. The invisible signature uses a pure field
//! dictionary without a widget annotation — legal per ISO 32000 and the
//! classical invisible-signing form — so no page object is ever
//! rewritten. Any structure outside the supported subset fails closed.

use lopdf::{Document, Object};

/// Reserved bytes for the hex-encoded CMS blob inside /Contents.
/// Generous for a minimal signed-data with one or two certificates and
/// no embedded revocation material; the tail is zero-padded, which the
/// verifier's DER-prefix extraction already tolerates.
pub const CMS_HOLE_BYTES: usize = 8192;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WriteError {
    /// Input could not be parsed, is encrypted, or carries structures
    /// outside the supported subset. Nothing is written.
    Unsupported,
    /// The field name contains characters unsafe for a PDF string.
    InvalidFieldName,
    /// Platform randomness unavailable.
    RandomUnavailable,
}

/// Positions needed to embed the CMS after signing, plus the byte
/// ranges the signature must cover. All offsets are absolute in the
/// output buffer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedRevision {
    /// Complete output bytes with the /Contents hole still zeroed.
    pub bytes: Vec<u8>,
    /// Absolute offsets of the hole contents (between `<` and `>`).
    pub hole_start: usize,
    pub hole_end: usize,
    /// The four byte-range values [first_start, first_len, second_start, second_len].
    pub byte_range: [u64; 4],
}

struct ObjectToWrite {
    id: (u32, u16),
    body: String,
    /// Structural position of the CMS hole inside the body, known from
    /// construction — present only on the signature dictionary.
    hole_offset: Option<usize>,
}

/// Build the unsigned revision: original bytes verbatim plus the
/// appended signature revision with a zeroed hole. The byte-range
/// values are already final — the hole geometry never moves afterward.
/// Document-timestamp revision shape: the signature dictionary is
/// `/Type /DocTimeStamp` with `/SubFilter /ETSI.RFC3161` and carries
/// no signing-time string — the timestamp token IS the time evidence.
pub fn prepare_timestamp_revision(
    input: &[u8],
    field_name: &str,
) -> Result<PreparedRevision, WriteError> {
    prepare_revision_typed(input, field_name, "", true)
}

pub fn prepare_revision(
    input: &[u8],
    field_name: &str,
    signing_time: &str,
) -> Result<PreparedRevision, WriteError> {
    prepare_revision_typed(input, field_name, signing_time, false)
}

fn prepare_revision_typed(
    input: &[u8],
    field_name: &str,
    signing_time: &str,
    document_timestamp: bool,
) -> Result<PreparedRevision, WriteError> {
    if !field_name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err(WriteError::InvalidFieldName);
    }
    // The signing time is interpolated into the signature dictionary;
    // anything outside the PDF date charset could break out of the /M
    // string and inject dictionary content or a fake hole marker.
    if !document_timestamp
        && (signing_time.len() > 32
            || !signing_time.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'+' | b'-' | b'\'')
            }))
    {
        return Err(WriteError::InvalidFieldName);
    }
    let document = Document::load_mem(input).map_err(|_| WriteError::Unsupported)?;
    if document.trailer.has(b"Encrypt") {
        return Err(WriteError::Unsupported);
    }
    let reference = |key: &[u8]| -> Result<(u32, u16), WriteError> {
        document
            .trailer
            .get(key)
            .ok()
            .and_then(|object| object.as_reference().ok())
            .ok_or(WriteError::Unsupported)
    };
    let root = reference(b"Root")?;
    let info = reference(b"Info").ok();

    // Object allocation: re-written objects keep their existing ids and
    // generations; only genuinely new objects allocate fresh ids.
    let signature_id = (document.max_id + 1, 0u16);
    let field_id = (document.max_id + 2, 0u16);
    let mut next_free = document.max_id + 3;

    let catalog = document
        .get_object(root)
        .map_err(|_| WriteError::Unsupported)?
        .as_dict()
        .map_err(|_| WriteError::Unsupported)?
        .clone();
    let (acroform_id, acroform_created) = match catalog.get(b"AcroForm").ok() {
        None => {
            let id = (next_free, 0u16);
            next_free += 1;
            (id, true)
        }
        Some(object) => match object {
            Object::Reference(id) => (*id, false),
            // A direct AcroForm dictionary cannot be shadowed
            // incrementally without relocating it — unsupported.
            _ => return Err(WriteError::Unsupported),
        },
    };
    let highest_id = next_free - 1;

    // The signature body is built as prefix + zeroed hole + suffix so
    // the hole position inside the body is known structurally — never by
    // scanning for a marker that crafted input could imitate.
    let signature_parts = |byte_range: [u64; 4]| -> (String, String) {
        let prefix = if document_timestamp {
            format!(
                "<< /Type /DocTimeStamp /Filter /Adobe.PPKLite /SubFilter /ETSI.RFC3161
                 /ByteRange [{} {} {} {}]
                 /Contents <",
                byte_range[0], byte_range[1], byte_range[2], byte_range[3],
            )
        } else {
            format!(
                "<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached
                 /M ({signing_time})
                 /ByteRange [{} {} {} {}]
                 /Contents <",
                byte_range[0], byte_range[1], byte_range[2], byte_range[3],
            )
        };
        (prefix, ">\n>>".to_string())
    };

    // Pure field dictionary — no widget annotation, no page rewrite.
    let field_body = format!(
        "<< /FT /Sig /T ({field_name}) /V {} {} R >>",
        signature_id.0, signature_id.1,
    );

    let acroform_body = if acroform_created {
        format!(
            "<< /Fields [{} {} R] /SigFlags 3 /DA (/Helv 0 Tf 0 g) >>",
            field_id.0, field_id.1
        )
    } else {
        let existing = document
            .get_object(acroform_id)
            .map_err(|_| WriteError::Unsupported)?
            .as_dict()
            .map_err(|_| WriteError::Unsupported)?
            .clone();
        let mut fields = existing
            .get(b"Fields")
            .ok()
            .and_then(|object| object.as_array().ok().cloned())
            .ok_or(WriteError::Unsupported)?;
        if !fields
            .iter()
            .all(|item| matches!(item, Object::Reference(_)))
        {
            return Err(WriteError::Unsupported);
        }
        fields.push(Object::Reference(field_id));
        let mut entries = existing;
        entries.set("Fields", Object::Array(fields));
        entries.set("SigFlags", Object::Integer(3));
        serialize_dictionary(&entries)?
    };

    let permanent_id = document
        .trailer
        .get(b"ID")
        .ok()
        .and_then(|object| object.as_array().ok())
        .and_then(|array| array.first())
        .and_then(|object| object.as_str().ok())
        .map(|bytes| bytes.to_vec());
    let fresh_id = random_bytes(16)?;

    // Iterate the layout until byte-range digit widths stabilize. Widths
    // grow monotonically, so this converges in a few passes.
    let mut byte_range = [0u64, 1, 1, 1];
    for _ in 0..6 {
        let (prefix, suffix) = signature_parts(byte_range);
        let hole_offset = prefix.len();
        let signature_body = format!("{prefix}{}{suffix}", "0".repeat(CMS_HOLE_BYTES * 2));
        let mut objects = vec![
            ObjectToWrite {
                id: signature_id,
                body: signature_body,
                hole_offset: Some(hole_offset),
            },
            ObjectToWrite {
                id: field_id,
                body: field_body.clone(),
                hole_offset: None,
            },
            ObjectToWrite {
                id: acroform_id,
                body: acroform_body.clone(),
                hole_offset: None,
            },
        ];
        if acroform_created {
            let mut rewritten = catalog.clone();
            rewritten.set("AcroForm", Object::Reference(acroform_id));
            objects.push(ObjectToWrite {
                id: root,
                body: serialize_dictionary(&rewritten)?,
                hole_offset: None,
            });
        }
        let built = layout(
            input,
            &document,
            &objects,
            root,
            info,
            highest_id,
            permanent_id.as_deref(),
            &fresh_id,
        );
        let total = built.bytes.len() as u64;
        // PDF byte-range convention: the unsigned gap is exactly the
        // /Contents value including its angle brackets. hole_start is the
        // first hex digit and hole_end the closing bracket position, so
        // the ranges stop before the opening bracket and resume after
        // the closing one.
        let final_range = [
            0u64,
            built.hole_start as u64 - 1,
            built.hole_end as u64 + 1,
            total - (built.hole_end as u64 + 1),
        ];
        if final_range == byte_range {
            return Ok(PreparedRevision {
                bytes: built.bytes,
                hole_start: built.hole_start,
                hole_end: built.hole_end,
                byte_range: final_range,
            });
        }
        byte_range = final_range;
    }
    Err(WriteError::Unsupported)
}

struct Built {
    bytes: Vec<u8>,
    hole_start: usize,
    hole_end: usize,
}

#[allow(clippy::too_many_arguments)]
fn layout(
    input: &[u8],
    document: &Document,
    objects: &[ObjectToWrite],
    root: (u32, u16),
    info: Option<(u32, u16)>,
    highest_id: u32,
    permanent_id: Option<&[u8]>,
    fresh_id: &[u8],
) -> Built {
    let mut bytes = input.to_vec();
    if !bytes.last().is_some_and(|byte| byte.is_ascii_whitespace()) {
        bytes.push(b'\n');
    }

    // The signature dictionary is always objects[0]; compute its hole
    // analytically from the serialization layout.
    let mut offsets: Vec<((u32, u16), usize)> = Vec::new();
    let mut hole = (0usize, 0usize);
    for object in objects {
        offsets.push((object.id, bytes.len()));
        let header = format!("{} {} obj\n", object.id.0, object.id.1);
        bytes.extend_from_slice(header.as_bytes());
        if let Some(hole_offset) = object.hole_offset {
            let object_start = offsets.last().map(|(_, off)| *off).unwrap_or(0);
            let start = object_start + header.len() + hole_offset;
            hole = (start, start + CMS_HOLE_BYTES * 2);
        }
        bytes.extend_from_slice(object.body.as_bytes());
        bytes.extend_from_slice(b"\nendobj\n");
    }

    // Xref section: objects sorted by id, grouped into contiguous runs.
    offsets.sort_by_key(|(id, _)| id.0);
    let xref_start = bytes.len();
    bytes.extend_from_slice(b"xref\n");
    let mut index = 0;
    while index < offsets.len() {
        let run_end = {
            let mut end = index;
            while end + 1 < offsets.len() && offsets[end + 1].0.0 == offsets[end].0.0 + 1 {
                end += 1;
            }
            end
        };
        bytes.extend_from_slice(
            format!("{} {}\n", offsets[index].0.0, run_end - index + 1).as_bytes(),
        );
        for ((_, generation), offset) in &offsets[index..=run_end] {
            bytes.extend_from_slice(format!("{offset:010} {generation:05} n \n").as_bytes());
        }
        index = run_end + 1;
    }

    let original_size = document
        .trailer
        .get(b"Size")
        .ok()
        .and_then(|object| object.as_i64().ok())
        .and_then(|value| u32::try_from(value).ok())
        .unwrap_or(0);
    let mut trailer = format!(
        "trailer\n<< /Size {} /Root {} {} R /Prev {}",
        (highest_id + 1).max(original_size),
        root.0,
        root.1,
        document.xref_start
    );
    if let Some((id, generation)) = info {
        trailer.push_str(&format!(" /Info {id} {generation} R"));
    }
    let permanent_hex = permanent_id
        .map(hex_encode)
        .unwrap_or_else(|| hex_encode(fresh_id));
    trailer.push_str(&format!(
        " /ID [<{permanent_hex}> <{}>] >>\nstartxref\n{xref_start}\n%%EOF\n",
        hex_encode(fresh_id),
    ));
    bytes.extend_from_slice(trailer.as_bytes());

    Built {
        bytes,
        hole_start: hole.0,
        hole_end: hole.1,
    }
}

/// Embed the CMS blob into the prepared revision. Pure in-memory patch:
/// the hole never moves, hex encoding is exactly 2x, the tail stays
/// zero-padded. Fails rather than truncating an oversized blob.
pub fn embed_cms(prepared: &mut PreparedRevision, cms: &[u8]) -> Result<(), WriteError> {
    if cms.len() > CMS_HOLE_BYTES || cms.is_empty() {
        return Err(WriteError::Unsupported);
    }
    let hex = hex_encode(cms);
    prepared.bytes[prepared.hole_start..prepared.hole_start + hex.len()]
        .copy_from_slice(hex.as_bytes());
    Ok(())
}

fn serialize_dictionary(dictionary: &lopdf::Dictionary) -> Result<String, WriteError> {
    let mut body = String::from("<<");
    for (key, value) in dictionary.iter() {
        body.push_str(&format!(
            " /{} {}",
            regular_name(key)?,
            serialize_object(value)?
        ));
    }
    body.push_str(" >>");
    Ok(body)
}

/// Names and dictionary keys are re-emitted verbatim; anything outside
/// the regular unescaped character set cannot be re-serialized safely
/// (lopdf decodes #-escapes when parsing), so it fails closed.
fn regular_name(bytes: &[u8]) -> Result<String, WriteError> {
    if bytes.is_empty()
        || !bytes.iter().all(|byte| {
            matches!(byte, 0x21..=0x7e)
                && !matches!(
                    *byte,
                    b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%' | b'#'
                )
        })
    {
        return Err(WriteError::Unsupported);
    }
    Ok(bytes.iter().map(|byte| *byte as char).collect())
}

fn serialize_object(object: &Object) -> Result<String, WriteError> {
    match object {
        Object::Null => Ok("null".into()),
        Object::Boolean(value) => Ok(value.to_string()),
        Object::Integer(value) => Ok(value.to_string()),
        Object::Real(value) => Ok(format!("{value}")),
        Object::Name(name) => Ok(format!("/{}", regular_name(name)?)),
        Object::Reference((id, generation)) => Ok(format!("{id} {generation} R")),
        Object::String(bytes, _) => Ok(format!("({})", escape_pdf_string(bytes))),
        Object::Array(items) => {
            let inner = items
                .iter()
                .map(serialize_object)
                .collect::<Result<Vec<_>, _>>()?
                .join(" ");
            Ok(format!("[{inner}]"))
        }
        Object::Dictionary(dictionary) => serialize_dictionary(dictionary),
        // Streams and anything exotic are outside the supported subset
        // for catalog/acroform rewriting.
        _ => Err(WriteError::Unsupported),
    }
}

fn escape_pdf_string(bytes: &[u8]) -> String {
    let mut out = String::new();
    for &byte in bytes {
        match byte {
            b'(' | b')' | b'\\' => {
                out.push('\\');
                out.push(byte as char);
            }
            0x20..=0x7e => out.push(byte as char),
            other => out.push_str(&format!("\\{other:03o}")),
        }
    }
    out
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 15) as usize] as char);
    }
    out
}

fn random_bytes(count: usize) -> Result<Vec<u8>, WriteError> {
    use windows_sys::Win32::Security::Cryptography::{
        BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
    };
    let mut bytes = vec![0u8; count];
    let status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            bytes.as_mut_ptr(),
            bytes.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status != 0 {
        return Err(WriteError::RandomUnavailable);
    }
    Ok(bytes)
}
