//! Private form filling (slice 15.08): writes approved values into
//! AcroForm fields and produces the filled document — executing ONLY
//! against a verified approval. The fill never logs values, never
//! returns them, never touches fields outside the approved mapping.

use crate::fill_approval::{FillApproval, verify_against_approval};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FillError {
    /// Approval verification failed — exact drift rejection upstream.
    ApprovalMismatch,
    /// An approved field name does not exist in the document — the
    /// review was against reality, so this means document substitution.
    FieldMissing,
    /// Field type is not fillable by this implementation (signature
    /// fields are never fillable — they are signing targets).
    UnfillableField,
    Malformed,
    OutputExists,
    Io,
    /// Two or more fields share the approved name — the spec demands
    /// exact targeting, never first-wins.
    AmbiguousField,
    /// The value exceeds the field's declared MaxLen — overflow fails
    /// closed rather than silently truncating a private value.
    Overflow,
    /// XFA layers, JavaScript, additional actions or open actions —
    /// active content is rejected in v1, never "sanitized".
    ActiveContent,
    /// The document carries a certification or an applied signature —
    /// altering signed content is never permitted.
    SignedOrCertified,
    /// Encrypted input fails at the same honesty boundary as parse.
    Encrypted,
}

impl FillError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::ApprovalMismatch => "fill-approval-mismatch",
            Self::FieldMissing => "fill-field-missing",
            Self::UnfillableField => "fill-field-unfillable",
            Self::Malformed => "fill-document-malformed",
            Self::OutputExists => "fill-output-exists-never-overwrite",
            Self::Io => "fill-io-failure",
            Self::AmbiguousField => "fill-field-ambiguous-never-first-wins",
            Self::Overflow => "fill-overflow-maxlen-exceeded",
            Self::ActiveContent => "fill-active-content-unsupported",
            Self::SignedOrCertified => "fill-signed-or-certified-never-alter",
            Self::Encrypted => "fill-encrypted-unsupported",
        }
    }
}

/// Encode a field value with correct PDF text-string semantics:
/// pure-ASCII values stay literal; anything beyond encodes UTF-16BE
/// with the byte-order marker as a hex string — the only encoding
/// carrying Romanian diacritics (s/t comma-below are outside
/// PDFDocEncoding entirely) into a conforming PDF.
fn encode_text_string(value: &str) -> lopdf::Object {
    if value.is_ascii() {
        lopdf::Object::string_literal(value)
    } else {
        let mut bytes = vec![0xFE, 0xFF];
        for unit in value.encode_utf16() {
            bytes.extend_from_slice(&unit.to_be_bytes());
        }
        lopdf::Object::String(bytes, lopdf::StringFormat::Hexadecimal)
    }
}

/// Execute a fill: verified approval, exact mappings, atomic output.
/// Returns only the output path — never values, never field content.
pub fn execute_fill(
    document_bytes: &[u8],
    approval: &FillApproval,
    mappings: &[(&str, &str)],
    document_sha256: &str,
    output_path: &std::path::Path,
) -> Result<(), FillError> {
    verify_against_approval(
        approval,
        document_sha256,
        mappings,
        &output_path.display().to_string(),
    )
    .map_err(|_| FillError::ApprovalMismatch)?;
    if output_path.exists() {
        return Err(FillError::OutputExists);
    }
    let mut document =
        lopdf::Document::load_mem(document_bytes).map_err(|_| FillError::Malformed)?;
    // Same honesty boundary as pdf_parse: encrypted input is unsupported.
    if document.was_encrypted()
        || document.is_encrypted()
        || document.trailer.get(b"Encrypt").is_ok()
    {
        return Err(FillError::Encrypted);
    }
    // Locate and fill exactly the approved fields.
    let (_, root_obj) = document
        .trailer
        .get(b"Root")
        .and_then(|r| document.dereference(r))
        .map_err(|_| FillError::Malformed)?;
    let root_dict = root_obj.as_dict().map_err(|_| FillError::Malformed)?;
    let acroform_ref = root_dict
        .get(b"AcroForm")
        .map_err(|_| FillError::Malformed)?
        .clone();
    let acroform_dict = document
        .dereference(&acroform_ref)
        .and_then(|(_, obj)| obj.as_dict())
        .map_err(|_| FillError::Malformed)?
        .clone();
    // v1 rejects active forms outright rather than claiming sanitation:
    // XFA hybrid layers, document-level open/named actions, JavaScript.
    if acroform_dict.get(b"XFA").is_ok() {
        return Err(FillError::ActiveContent);
    }
    if root_dict.get(b"OpenAction").is_ok() || root_dict.get(b"AA").is_ok() {
        return Err(FillError::ActiveContent);
    }
    if let Ok((_, names_obj)) = root_dict
        .get(b"Names")
        .and_then(|n| document.dereference(n))
    {
        if let Ok(names_dict) = names_obj.as_dict() {
            if names_dict.get(b"JavaScript").is_ok() {
                return Err(FillError::ActiveContent);
            }
        }
    }
    // Never alter signed or certified content: a certification in Perms
    // or any signature field already carrying a value closes the form.
    if root_dict.get(b"Perms").is_ok() {
        return Err(FillError::SignedOrCertified);
    }
    let field_refs = acroform_dict
        .get(b"Fields")
        .and_then(|f| f.as_array())
        .map_err(|_| FillError::Malformed)?
        .clone();
    // Collect field object ids and names first (immutable pass).
    let mut field_index: Vec<(lopdf::ObjectId, String, String)> = Vec::new();
    for field_ref in &field_refs {
        let Ok((_, field_obj)) = document.dereference(field_ref) else {
            continue;
        };
        let Ok(dict) = field_obj.as_dict() else {
            continue;
        };
        let name = dict
            .get(b"T")
            .and_then(|t| t.as_str())
            .map(|s| String::from_utf8_lossy(s).to_string())
            .unwrap_or_default();
        let ftype = dict
            .get(b"FT")
            .and_then(|t| t.as_name())
            .map(|n| String::from_utf8_lossy(n).to_string())
            .unwrap_or_default();
        if let Some((id, _)) = field_ref.as_reference().ok().map(|r| (r, ())) {
            field_index.push((id, name, ftype));
        }
    }
    // Certification evidence: a signature field already carrying a
    // value means the document is signed — never alter it.
    for (id, _, ftype) in &field_index {
        if ftype == "Sig" {
            if let Ok((_, obj)) = document.dereference(&lopdf::Object::Reference(*id)) {
                if let Ok(dict) = obj.as_dict() {
                    if dict.get(b"V").is_ok() {
                        return Err(FillError::SignedOrCertified);
                    }
                }
            }
        }
    }
    // Fill pass: exact approved names only — ambiguity rejects, never
    // first-wins; field-level additional actions reject as active
    // content; declared MaxLen overflow fails closed; values encode
    // with correct PDF text-string semantics so Romanian diacritics
    // survive the round-trip byte-exactly.
    for (name, value) in mappings {
        let matches: Vec<&(lopdf::ObjectId, String, String)> =
            field_index.iter().filter(|(_, n, _)| n == name).collect();
        if matches.is_empty() {
            return Err(FillError::FieldMissing);
        }
        if matches.len() > 1 {
            return Err(FillError::AmbiguousField);
        }
        let (id, _, ftype) = matches[0];
        if ftype == "Sig" {
            return Err(FillError::UnfillableField);
        }
        // Re-read the field for gate checks before mutating.
        let (maxlen, has_aa) = {
            let Ok(object) = document.get_object_mut(*id) else {
                return Err(FillError::Malformed);
            };
            let lopdf::Object::Dictionary(dict) = object else {
                return Err(FillError::Malformed);
            };
            let maxlen = dict.get(b"MaxLen").and_then(|m| m.as_i64()).ok();
            let has_aa = dict.get(b"AA").is_ok();
            if has_aa {
                return Err(FillError::ActiveContent);
            }
            if let Some(limit) = maxlen {
                if limit >= 0 && value.chars().count() as i64 > limit {
                    return Err(FillError::Overflow);
                }
            }
            dict.set("V", encode_text_string(value));
            // An existing appearance stream is now stale — removing it
            // forces regeneration rather than displaying the pre-fill
            // empty rendering over the real value.
            dict.remove(b"AP");
            (maxlen, has_aa)
        };
        let _ = (maxlen, has_aa);
    }
    // Appearance regeneration is viewer-delegated in v1, honestly:
    // NeedAppearances instructs conforming viewers (Acrobat class) to
    // render the values themselves. Pre-rendering appearances would
    // require embedded Unicode font subsetting — a separately designed
    // lane, documented as such rather than faked.
    if let Ok(lopdf::Object::Dictionary(acroform_mut)) = document.get_object_mut(
        acroform_ref
            .as_reference()
            .map_err(|_| FillError::Malformed)?,
    ) {
        acroform_mut.set("NeedAppearances", lopdf::Object::Boolean(true));
    }
    // Atomic publication through the established primitive: operation-
    // owned unique temporary, write+sync, rename-no-replace — the
    // correct Windows no-overwrite semantic, since std rename replaces
    // on Windows and a check-then-rename pair races. Collision and
    // interruption can never overwrite; durability doubt is honest.
    let mut bytes = Vec::new();
    document.save_to(&mut bytes).map_err(|_| FillError::Io)?;
    crate::publish::publish_new_file(output_path, &bytes).map_err(|error| {
        if matches!(error.kind, crate::publish::PublishErrorKind::Collision) {
            FillError::OutputExists
        } else {
            FillError::Io
        }
    })?;
    Ok(())
}
