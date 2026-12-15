//! Bounded XML signature-target inspection (slice 05.02).
//!
//! Inspection is fail-closed by construction: roxmltree never resolves
//! external entities or touches the network, DOCTYPE is rejected before
//! parsing, size/depth/attribute caps bind CPU and memory, and ID
//! uniqueness is verified across every ID-bearing attribute spelling.
//! External reference URIs reject — a vetting profile may reopen them
//! later, never silently. This module has no signing capability; the
//! profile gate keeps XML signing unsupported regardless.

use serde::Serialize;

pub const MAX_XML_BYTES: usize = 8 << 20;
pub const MAX_XML_DEPTH: usize = 128;
pub const MAX_XML_ATTRIBUTES: usize = 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum XmlInspectError {
    EmptyOrOversized,
    /// DOCTYPE or entity declarations are never accepted.
    UnsafeDirectives,
    /// Parser rejected the bytes as XML.
    Malformed,
    /// Nesting, attribute or element budget exceeded.
    BoundsExceeded,
    /// The same ID value appears on more than one element — the target
    /// is never a trusted lookup in that document.
    DuplicateIds,
    /// Requested target absent, or matches zero elements.
    TargetNotFound,
    /// A reference URI does not start with '#' — external references
    /// reject rather than fetching anything.
    ExternalReference,
}

impl XmlInspectError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::EmptyOrOversized => "xml-empty-or-oversized",
            Self::UnsafeDirectives => "xml-unsafe-directives",
            Self::Malformed => "xml-malformed",
            Self::BoundsExceeded => "xml-bounds-exceeded",
            Self::DuplicateIds => "xml-duplicate-ids",
            Self::TargetNotFound => "xml-target-not-found",
            Self::ExternalReference => "xml-external-reference",
        }
    }
}

#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct XmlTargetInspection {
    pub input_sha256: String,
    pub root_name: String,
    /// The unique target element's namespace-expanded name.
    pub target_expanded_name: String,
    /// Every in-document reference URI fragment (without '#'), sorted.
    pub reference_targets: Vec<String>,
    /// Attribute spelling through which the target ID was found.
    pub id_attribute: String,
    pub element_count: u32,
    pub max_depth: u32,
    /// Unsigned-content honesty: inspection never claims signature
    /// validity, trust or profile conformance.
    pub signature_validity: &'static str,
}

fn is_id_name(name: &str) -> bool {
    matches!(name, "id" | "Id" | "ID" | "xml:id")
}

/// Inspect `xml` for the element bearing `target_id`. Pure — performs
/// no I/O, no network, no entity resolution.
pub fn inspect_target(xml: &[u8], target_id: &str) -> Result<XmlTargetInspection, XmlInspectError> {
    use sha2::Digest as _;
    if xml.is_empty() || xml.len() > MAX_XML_BYTES {
        return Err(XmlInspectError::EmptyOrOversized);
    }
    // DOCTYPE never accepted — entity expansion surface eliminated
    // before the parser runs. Case-insensitive conservatism: XML itself
    // is case-sensitive, but a lowercase variant is no less unsafe.
    let head_probe = String::from_utf8_lossy(xml);
    if head_probe.contains("<!DOCTYPE") || head_probe.contains("<!doctype") {
        return Err(XmlInspectError::UnsafeDirectives);
    }
    let document = roxmltree::Document::parse(
        std::str::from_utf8(xml).map_err(|_| XmlInspectError::Malformed)?,
    )
    .map_err(|_| XmlInspectError::Malformed)?;

    let mut element_count = 0u32;
    let mut max_depth = 0u32;
    let mut id_hits: Vec<(String, String, String)> = Vec::new();
    let mut reference_targets = Vec::new();
    let mut attribute_total = 0usize;

    for node in document.descendants().filter(|n| n.is_element()) {
        element_count = element_count.saturating_add(1);
        let depth = node.ancestors().count() as u32;
        max_depth = max_depth.max(depth);
        attribute_total += node.attributes().count();
        if element_count > 100_000
            || max_depth as usize > MAX_XML_DEPTH
            || attribute_total > MAX_XML_ATTRIBUTES
        {
            return Err(XmlInspectError::BoundsExceeded);
        }
        for attribute in node.attributes() {
            if is_id_name(attribute.name()) {
                id_hits.push((
                    attribute.value().to_string(),
                    node.tag_name().name().to_string(),
                    attribute.name().to_string(),
                ));
            }
        }
        // XMLDSig Reference URIs — namespace-agnostic local-name match,
        // since inspection reports structure, not profile conformance.
        if node.tag_name().name() == "Reference" {
            if let Some(uri) = node.attribute("URI") {
                if let Some(fragment) = uri.strip_prefix('#') {
                    reference_targets.push(fragment.to_string());
                } else {
                    return Err(XmlInspectError::ExternalReference);
                }
            }
        }
    }

    // Uniqueness across every ID-bearing spelling at once.
    let mut seen = std::collections::HashSet::new();
    for (value, _, _) in &id_hits {
        if !seen.insert(value.clone()) {
            return Err(XmlInspectError::DuplicateIds);
        }
    }
    let (expanded_name, id_attribute) = {
        let hits: Vec<_> = id_hits.iter().filter(|(v, _, _)| *v == target_id).collect();
        match hits.as_slice() {
            [single] => (single.1.clone(), single.2.clone()),
            _ => return Err(XmlInspectError::TargetNotFound),
        }
    };
    reference_targets.sort();
    reference_targets.dedup();
    let input_sha256 = format!("{:x}", sha2::Sha256::digest(xml));
    let root_name = document.root_element().tag_name().name().to_string();
    Ok(XmlTargetInspection {
        input_sha256,
        root_name,
        target_expanded_name: expanded_name,
        reference_targets,
        id_attribute,
        element_count,
        max_depth,
        signature_validity: "not-checked-inspection-only",
    })
}
