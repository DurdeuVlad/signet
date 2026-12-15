//! PDF form field inspection (slice 15.06): maps supported AcroForm
//! fields — names, types, positions — so a user can select what to
//! fill. Values are NEVER part of inspection output: the inspection
//! answer is structural only, because field values are the private
//! resource the identity lanes protect.

use serde::Serialize;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FormInspectError {
    Malformed,
    Unsupported,
}

impl FormInspectError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::Malformed => "form-inspect-malformed",
            Self::Unsupported => "form-inspect-unsupported",
        }
    }
}

#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct FormField {
    pub name: String,
    /// PDF field type: Tx (text), Btn (button/checkbox/radio), Ch
    /// (choice), Sig (signature). Unknown types report exactly.
    pub field_type: String,
    /// Whether the field currently carries any value — presence only,
    /// never the value bytes.
    pub has_value: bool,
    /// Whether the field is read-only per its flags.
    pub read_only: bool,
    pub required: bool,
}

#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct FormInspection {
    pub has_acroform: bool,
    pub fields: Vec<FormField>,
    /// NeedAppearances matters for fill correctness downstream.
    pub need_appearances: bool,
    /// XFA presence: hybrid forms carry an XML layer signet does not
    /// support — disclosed honestly, never silently flattened.
    pub xfa_present: bool,
    /// Structural honesty: inspection never reads field values.
    pub values_read: bool,
}

fn field_type_name(type_ref: Option<&[u8]>) -> String {
    match type_ref {
        Some(b"Tx") => "text".to_string(),
        Some(b"Btn") => "button".to_string(),
        Some(b"Ch") => "choice".to_string(),
        Some(b"Sig") => "signature".to_string(),
        Some(other) => format!("unknown-{}", String::from_utf8_lossy(other)),
        None => "untyped".to_string(),
    }
}

/// Inspect a parsed PDF document's form structure. Structural output
/// only — the implementation never touches /V value content.
pub fn inspect_forms(document: &lopdf::Document) -> Result<FormInspection, FormInspectError> {
    let (_, root_obj) = document
        .trailer
        .get(b"Root")
        .and_then(|r| document.dereference(r))
        .map_err(|_| FormInspectError::Malformed)?;
    let root_dict = root_obj
        .as_dict()
        .map_err(|_| FormInspectError::Malformed)?;
    let acroform_ref = match root_dict.get(b"AcroForm") {
        Ok(reference) => reference.clone(),
        Err(_) => {
            return Ok(FormInspection {
                has_acroform: false,
                fields: Vec::new(),
                need_appearances: false,
                xfa_present: false,
                values_read: false,
            });
        }
    };
    let acroform = document
        .dereference(&acroform_ref)
        .and_then(|(_, obj)| obj.as_dict())
        .map_err(|_| FormInspectError::Malformed)?;
    let xfa_present = acroform.get(b"XFA").is_ok();
    let need_appearances = acroform
        .get(b"NeedAppearances")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let mut fields = Vec::new();
    if let Ok(field_refs) = acroform.get(b"Fields").and_then(|f| f.as_array()) {
        for field_ref in field_refs {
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
                .unwrap_or_else(|_| "unnamed".into());
            let name = if name.is_empty() {
                "unnamed".into()
            } else {
                name
            };
            let ftype: Option<Vec<u8>> = dict
                .get(b"FT")
                .and_then(|t| t.as_name())
                .ok()
                .map(<[u8]>::to_vec);
            let flags = dict.get(b"Ff").and_then(|f| f.as_i64()).unwrap_or(0);
            let flags = if flags < 0 { 0 } else { flags };
            fields.push(FormField {
                name,
                field_type: field_type_name(ftype.as_deref()),
                has_value: dict.get(b"V").is_ok(),
                read_only: flags & 1 != 0,
                required: flags & 2 != 0,
            });
        }
    }
    Ok(FormInspection {
        has_acroform: true,
        fields,
        need_appearances,
        xfa_present,
        values_read: false,
    })
}
