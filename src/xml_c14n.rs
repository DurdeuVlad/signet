//! XML Canonicalization 1.0 (inclusive, without comments) for the
//! bounded input profile: no DTDs, no external entities, UTF-8 only.
//!
//! W3C REC-xml-c14n-20010315 over a quick-xml event stream with exact
//! prefix preservation. Canonicalizing a subtree uses a single
//! full-document pass: namespace context accumulates from the document
//! root (inclusive C14N requires ancestor namespace context), while
//! only the target subtree emits bytes. The enveloped-signature
//! transform is a skip predicate over the Signature subtree.

use quick_xml::events::Event;
use quick_xml::reader::Reader;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum C14nError {
    Malformed,
    /// CDATA is outside the bounded input profile.
    UnsupportedCdata,
    /// A duplicate unique-ID attribute — wrapping-attack vector.
    DuplicateId,
}

impl C14nError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::Malformed => "xml-malformed",
            Self::UnsupportedCdata => "xml-unsupported-cdata",
            Self::DuplicateId => "xml-duplicate-id",
        }
    }
}

fn escape_text(value: &str, output: &mut String) {
    for ch in value.chars() {
        match ch {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            '\r' => output.push_str("&#xD;"),
            _ => output.push(ch),
        }
    }
}

fn escape_attr(value: &str, output: &mut String) {
    for ch in value.chars() {
        match ch {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '"' => output.push_str("&quot;"),
            '\t' => output.push_str("&#x9;"),
            '\n' => output.push_str("&#xA;"),
            '\r' => output.push_str("&#xD;"),
            _ => output.push(ch),
        }
    }
}

fn split_qname(name: &str) -> (&str, &str) {
    match name.split_once(':') {
        Some((prefix, local)) => (prefix, local),
        None => ("", name),
    }
}

/// One open element on the traversal stack.
struct OpenElement {
    /// Namespace bindings declared on this element.
    declared: Vec<(String, String)>,
    /// Whether this element's start tag bytes were emitted.
    emitted: bool,
    /// The closing tag text for emitted non-empty elements.
    close: String,
}

fn is_id_attribute(key: &str) -> bool {
    matches!(key, "id" | "Id" | "ID" | "xml:id")
}

/// Resolve the namespace bindings in scope at the current position:
/// nearest declaration wins per prefix, walking the open stack in
/// order (outermost first, so nearer frames override).
fn in_scope_at(stack: &[OpenElement], declared: &[(String, String)]) -> Vec<(String, String)> {
    let mut scope: Vec<(String, String)> = Vec::new();
    for frame in stack.iter() {
        for (prefix, uri) in &frame.declared {
            if let Some(existing) = scope.iter_mut().find(|(p, _)| p == prefix) {
                existing.1 = uri.clone();
            } else {
                scope.push((prefix.clone(), uri.clone()));
            }
        }
    }
    for (prefix, uri) in declared {
        if let Some(existing) = scope.iter_mut().find(|(p, _)| p == prefix) {
            existing.1 = uri.clone();
        } else {
            scope.push((prefix.clone(), uri.clone()));
        }
    }
    scope.retain(|(p, _)| p != "xml");
    scope
}

/// Canonicalize `document`, emitting only the subtree rooted at the
/// unique element bearing `target_id` on any ID spelling. When
/// `target_id` is `None`, the whole document emits (used for subtree
/// inputs already isolated textually). `skip_signature` omits any
/// element whose local name is `Signature` — the enveloped transform.
/// Canonicalize with the emission window defined by byte span: the
/// element whose start tag begins at `span_start` in the original
/// document opens the window; its end tag closes it. Namespace context
/// accumulates from the document root regardless — inclusive C14N
/// requires ancestor context, and a byte-isolated slice cannot provide
/// it. This is the correct primitive for SignedInfo canonicalization.
pub fn canonicalize_span(
    document: &[u8],
    span_start: usize,
    skip_signature: bool,
) -> Result<Vec<u8>, C14nError> {
    canonicalize_impl(document, TargetSpec::Span(span_start), skip_signature)
}

/// Canonicalize `document`, emitting only the subtree rooted at the
/// unique element bearing `target_id` on any ID spelling.
pub fn canonicalize_target(
    document: &[u8],
    target_id: Option<&str>,
    skip_signature: bool,
) -> Result<Vec<u8>, C14nError> {
    let spec = match target_id {
        Some(id) => TargetSpec::Id(id.to_string()),
        None => TargetSpec::Whole,
    };
    canonicalize_impl(document, spec, skip_signature)
}

enum TargetSpec {
    Whole,
    Id(String),
    Span(usize),
}

fn canonicalize_impl(
    document: &[u8],
    spec: TargetSpec,
    skip_signature: bool,
) -> Result<Vec<u8>, C14nError> {
    let text = std::str::from_utf8(document).map_err(|_| C14nError::Malformed)?;
    let mut reader = Reader::from_str(text);
    let mut output = String::new();
    let mut stack: Vec<OpenElement> = Vec::new();
    let mut window_depth: Option<usize> = None;
    let mut skip_depth: usize = 0;
    let mut seen_ids: std::collections::HashSet<String> = std::collections::HashSet::new();

    loop {
        let event = reader.read_event().map_err(|_| C14nError::Malformed)?;
        let is_empty_event = matches!(&event, Event::Empty(_));
        match event {
            Event::Start(e) | Event::Empty(e) => {
                let empty = is_empty_event;
                let qname = String::from_utf8_lossy(e.name().as_ref()).to_string();
                let depth = stack.len() + 1;

                if skip_depth > 0 {
                    if !empty {
                        skip_depth += 1;
                    }
                    continue;
                }

                let mut declared: Vec<(String, String)> = Vec::new();
                let mut attrs: Vec<(String, String, String)> = Vec::new();
                let mut target_hit = false;
                for attr in e.attributes() {
                    let attr = attr.map_err(|_| C14nError::Malformed)?;
                    let key = String::from_utf8_lossy(attr.key.as_ref()).to_string();
                    let value = attr
                        .decode_and_unescape_value(reader.decoder())
                        .map_err(|_| C14nError::Malformed)?
                        .to_string();
                    if key == "xmlns" {
                        declared.push((String::new(), value));
                    } else if let Some(prefix) = key.strip_prefix("xmlns:") {
                        declared.push((prefix.to_string(), value));
                    } else {
                        if is_id_attribute(&key) && !seen_ids.insert(value.clone()) {
                            return Err(C14nError::DuplicateId);
                        }
                        if let TargetSpec::Id(want) = &spec {
                            target_hit |= is_id_attribute(&key) && value == *want;
                        }
                        attrs.push((key.clone(), key.clone(), value));
                    }
                }

                let pos_after_tag = reader.buffer_position() as usize;
                let is_target = match &spec {
                    TargetSpec::Whole => depth == 1,
                    TargetSpec::Id(_) => target_hit,
                    TargetSpec::Span(s) => pos_after_tag == *s,
                };
                if is_target && window_depth.is_none() {
                    window_depth = Some(depth);
                }
                let in_window = window_depth.is_some();
                let is_signature = split_qname(&qname).1 == "Signature";
                let skip_this = skip_signature && is_signature && in_window;

                let mut emitted = false;
                let mut close = String::new();
                if in_window && !skip_this {
                    let in_scope = in_scope_at(&stack, &declared);
                    let at_window_root = window_depth == Some(depth);
                    let parent_scope = in_scope_at(&stack, &[]);
                    let mut ns_render: Vec<(String, String)> = Vec::new();
                    for (prefix, uri) in &in_scope {
                        let parent_has = !at_window_root
                            && parent_scope.iter().any(|(p, u)| p == prefix && u == uri);
                        if !parent_has && !uri.is_empty() {
                            ns_render.push((prefix.clone(), uri.clone()));
                        }
                    }
                    ns_render.sort_by(|a, b| a.0.cmp(&b.0));

                    output.push('<');
                    output.push_str(&qname);
                    for (prefix, uri) in &ns_render {
                        if prefix.is_empty() {
                            output.push_str(" xmlns=\"");
                        } else {
                            output.push_str(" xmlns:");
                            output.push_str(prefix);
                            output.push_str("=\"");
                        }
                        escape_attr(uri, &mut output);
                        output.push('"');
                    }

                    // Attribute sorting by (namespace URI, local name).
                    let resolve = |prefix: &str| -> String {
                        if prefix.is_empty() {
                            return String::new();
                        }
                        if prefix == "xml" {
                            return "http://www.w3.org/XML/1998/namespace".to_string();
                        }
                        in_scope
                            .iter()
                            .find(|(p, _)| p == prefix)
                            .map(|(_, u)| u.clone())
                            .unwrap_or_default()
                    };
                    let mut decorated: Vec<(String, String, String, String)> = attrs
                        .iter()
                        .map(|(key, _, value)| {
                            let (prefix, local) = split_qname(key);
                            (
                                resolve(prefix),
                                local.to_string(),
                                key.clone(),
                                value.clone(),
                            )
                        })
                        .collect();
                    decorated.sort_by(|a, b| {
                        (a.0.as_str(), a.1.as_str()).cmp(&(b.0.as_str(), b.1.as_str()))
                    });
                    for (_, _, key, value) in &decorated {
                        output.push(' ');
                        output.push_str(key);
                        output.push_str("=\"");
                        escape_attr(value, &mut output);
                        output.push('"');
                    }

                    // C14N spec section 3: empty elements are ALWAYS
                    // converted to start-end tag pairs — the self-closing
                    // form never appears in canonical output.
                    output.push('>');
                    close = format!("</{qname}>");
                    if empty {
                        output.push_str(&close);
                    }
                    emitted = true;
                }

                if skip_this {
                    if empty {
                        // empty skipped element: nothing to track
                    } else {
                        skip_depth = 1;
                    }
                }

                if empty {
                    if window_depth == Some(depth) {
                        window_depth = None;
                    }
                } else if !skip_this {
                    // Skipped elements never enter the stack: skip_depth
                    // alone tracks their subtree, and their end tag is
                    // consumed when skip_depth returns to zero.
                    stack.push(OpenElement {
                        declared,
                        emitted,
                        close,
                    });
                }
            }
            Event::End(_) => {
                if skip_depth > 0 {
                    // An end tag inside (or closing) the skipped subtree:
                    // no stack frame exists for these elements.
                    skip_depth -= 1;
                    continue;
                }
                if let Some(open) = stack.pop() {
                    if open.emitted {
                        output.push_str(&open.close);
                    }
                    if window_depth == Some(stack.len() + 1) {
                        window_depth = None;
                    }
                }
            }
            Event::Text(e) => {
                if window_depth.is_some() && skip_depth == 0 {
                    // xml_content resolves the predefined entities; the
                    // escape pass re-encodes them in canonical form.
                    let value = e.xml_content().map_err(|_| C14nError::Malformed)?;
                    escape_text(&value, &mut output);
                }
            }
            Event::CData(_) => return Err(C14nError::UnsupportedCdata),
            Event::Comment(_) | Event::Decl(_) | Event::DocType(_) | Event::PI(_) => {}
            Event::GeneralRef(e) => {
                // quick-xml surfaces entity references as discrete events.
                // The bounded profile rejects DOCTYPE, so only the five
                // predefined entities are legal; anything else fails closed.
                if window_depth.is_some() && skip_depth == 0 {
                    let name = e.decode().map_err(|_| C14nError::Malformed)?;
                    let resolved = match name.as_ref() {
                        "amp" => "&",
                        "lt" => "<",
                        "gt" => ">",
                        "quot" => "\"",
                        "apos" => "'",
                        _ => return Err(C14nError::Malformed),
                    };
                    escape_text(resolved, &mut output);
                }
            }
            Event::Eof => break,
        }
    }
    Ok(output.into_bytes())
}
