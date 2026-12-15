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
        }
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
    let field_refs = document
        .dereference(&acroform_ref)
        .and_then(|(_, obj)| obj.as_dict())
        .and_then(|d| d.get(b"Fields"))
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
    // Fill pass: exact approved names only.
    for (name, value) in mappings {
        let Some((id, _, ftype)) = field_index.iter().find(|(_, n, _)| n == name) else {
            return Err(FillError::FieldMissing);
        };
        if ftype == "Sig" {
            return Err(FillError::UnfillableField);
        }
        let Ok(object) = document.get_object_mut(*id) else {
            return Err(FillError::Malformed);
        };
        let lopdf::Object::Dictionary(dict) = object else {
            return Err(FillError::Malformed);
        };
        dict.set("V", lopdf::Object::string_literal(*value));
    }
    // Atomic output: temporary + rename, never overwrite.
    let temporary = output_path.with_extension("fill-tmp");
    document.save(&temporary).map_err(|_| FillError::Io)?;
    if output_path.exists() {
        let _ = std::fs::remove_file(&temporary);
        return Err(FillError::OutputExists);
    }
    std::fs::rename(&temporary, output_path).map_err(|_| {
        let _ = std::fs::remove_file(&temporary);
        FillError::Io
    })?;
    Ok(())
}
