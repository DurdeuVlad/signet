//! Form fill preview: validate a reference-to-target mapping document
//! against an inspected AcroForm without ever unlocking the vault,
//! resolving values or creating a filled document. The mapping is
//! untrusted data, not authorization; identity and reference existence
//! stay `unknown` until the private execute path.

use serde::Serialize;

use crate::form_inspect::FormInspection;

pub const MAPPING_SCHEMA: &str = "signet.identity.mapping.v1";
pub const MAX_MAPPING_BYTES: usize = 16 * 1024;
pub const MAX_MAPPINGS: usize = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MappingError {
    TooLarge,
    Malformed,
    UnknownSchema,
    InvalidIdentityRef,
    InvalidTarget,
    InvalidValueRef,
    LiteralValueRejected,
    DuplicateTarget,
    TooManyMappings,
    EmptyMappings,
}

impl MappingError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::TooLarge => "mapping-too-large",
            Self::Malformed => "mapping-malformed",
            Self::UnknownSchema => "mapping-unknown-schema",
            Self::InvalidIdentityRef => "mapping-invalid-identity-ref",
            Self::InvalidTarget => "mapping-invalid-target",
            Self::InvalidValueRef => "mapping-invalid-value-ref",
            Self::LiteralValueRejected => "mapping-literal-value-rejected",
            Self::DuplicateTarget => "mapping-duplicate-target",
            Self::TooManyMappings => "mapping-too-many",
            Self::EmptyMappings => "mapping-empty",
        }
    }
}

#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct MappingEntry {
    pub target: String,
    pub value_ref: String,
    pub eligibility: &'static str,
}

#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct FormPreview {
    pub input_sha256: String,
    pub identity_ref: String,
    pub identity_existence: &'static str,
    pub mappings: Vec<MappingEntry>,
    pub all_eligible: bool,
    pub fit: &'static str,
    pub output_policy: &'static str,
    pub vault_unlocked: bool,
    pub values_resolved: bool,
    pub persistent_write: bool,
    pub side_effects: &'static str,
}

fn valid_value_ref(text: &str) -> bool {
    // Exactly one dot joining two lowercase snake segments — no
    // arbitrary property paths, interpolation or formulas.
    let Some((namespace, name)) = text.split_once('.') else {
        return false;
    };
    let segment = |part: &str| {
        !part.is_empty()
            && part.len() <= 64
            && part
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            && part.as_bytes()[0].is_ascii_lowercase()
    };
    text.len() <= 130 && segment(namespace) && segment(name)
}

fn valid_target(text: &str) -> bool {
    // acroform: prefix plus a bounded printable field selector — no
    // whitespace control, no path or formula shapes.
    let Some(name) = text.strip_prefix("acroform:") else {
        return false;
    };
    !name.is_empty()
        && name.len() <= 128
        && text.len() <= 138
        && name
            .bytes()
            .all(|b| (b' '..=b'~').contains(&b) && !matches!(b, b'{' | b'}' | b'$' | b'`' | b'='))
}

fn valid_identity_ref(text: &str) -> bool {
    text.starts_with("id:")
        && text.len() >= 4
        && text.len() <= 80
        && text.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b':' | b'-' | b'_')
        })
}

pub struct ValidatedMapping {
    pub identity_ref: String,
    pub entries: Vec<(String, String)>,
}

/// Parse and validate a mapping document as untrusted data. Literal
/// values, unknown keys, interpolation shapes and duplicate targets
/// all reject before any form comparison.
pub fn parse_mapping(text: &str) -> Result<ValidatedMapping, MappingError> {
    if text.len() > MAX_MAPPING_BYTES {
        return Err(MappingError::TooLarge);
    }
    let document: serde_json::Value =
        serde_json::from_str(text).map_err(|_| MappingError::Malformed)?;
    let object = document.as_object().ok_or(MappingError::Malformed)?;
    if object
        .keys()
        .any(|key| key != "schema" && key != "identity_ref" && key != "fields")
    {
        return Err(MappingError::Malformed);
    }
    if object.get("schema").and_then(|v| v.as_str()) != Some(MAPPING_SCHEMA) {
        return Err(MappingError::UnknownSchema);
    }
    let identity_ref = object
        .get("identity_ref")
        .and_then(|v| v.as_str())
        .filter(|text| valid_identity_ref(text))
        .ok_or(MappingError::InvalidIdentityRef)?
        .to_string();
    let fields = object
        .get("fields")
        .and_then(|v| v.as_array())
        .ok_or(MappingError::Malformed)?;
    if fields.is_empty() {
        return Err(MappingError::EmptyMappings);
    }
    if fields.len() > MAX_MAPPINGS {
        return Err(MappingError::TooManyMappings);
    }
    let mut entries = Vec::new();
    for field in fields {
        let entry = field.as_object().ok_or(MappingError::Malformed)?;
        // A literal value key — or any key outside the exact pair — is
        // the smuggling vector the spec forbids. Reject its presence
        // distinctly before syntax checks.
        if entry
            .keys()
            .any(|key| key == "value" || key == "literal" || key == "text")
        {
            return Err(MappingError::LiteralValueRejected);
        }
        if entry
            .keys()
            .any(|key| key != "target" && key != "value_ref")
        {
            return Err(MappingError::Malformed);
        }
        let target = entry
            .get("target")
            .and_then(|v| v.as_str())
            .filter(|text| valid_target(text))
            .ok_or(MappingError::InvalidTarget)?
            .to_string();
        let value_ref = entry
            .get("value_ref")
            .and_then(|v| v.as_str())
            .filter(|text| valid_value_ref(text))
            .ok_or(MappingError::InvalidValueRef)?
            .to_string();
        if entries
            .iter()
            .any(|(existing, _): &(String, String)| *existing == target)
        {
            return Err(MappingError::DuplicateTarget);
        }
        entries.push((target, value_ref));
    }
    Ok(ValidatedMapping {
        identity_ref,
        entries,
    })
}

/// Evaluate the validated mapping against the form structure. Per-target
/// eligibility is exact: the field must exist exactly once, be a text
/// field and not be read-only. Fit stays unknown — geometry and content
/// fit are properties of the private execute, never the preview.
pub fn preview_fill(
    input_sha256: String,
    inspection: &FormInspection,
    mapping: &ValidatedMapping,
) -> FormPreview {
    let entries: Vec<MappingEntry> = mapping
        .entries
        .iter()
        .map(|(target, value_ref)| {
            let name = target.strip_prefix("acroform:").unwrap_or(target);
            let matches: Vec<_> = inspection
                .fields
                .iter()
                .filter(|field| field.name == name)
                .collect();
            let eligibility = if matches.is_empty() {
                "target-missing"
            } else if matches.len() > 1 {
                "target-ambiguous"
            } else if matches[0].field_type != "text" {
                "target-unsupported-type"
            } else if matches[0].read_only {
                "target-read-only"
            } else {
                "eligible"
            };
            MappingEntry {
                target: target.clone(),
                value_ref: value_ref.clone(),
                eligibility,
            }
        })
        .collect();
    let all_eligible = entries.iter().all(|entry| entry.eligibility == "eligible");
    FormPreview {
        input_sha256,
        identity_ref: mapping.identity_ref.clone(),
        identity_existence: "unknown-until-private-execute",
        mappings: entries,
        all_eligible,
        fit: "unknown",
        output_policy: "new-file-only-never-overwrite",
        vault_unlocked: false,
        values_resolved: false,
        persistent_write: false,
        side_effects: "none-without-explicit-plan-out",
    }
}
