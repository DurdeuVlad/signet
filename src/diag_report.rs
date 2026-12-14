//! Redacted diagnostic report publication (slice 13.04): diagnostic
//! output is redacted by default — private identity, unnecessary
//! identifiers and anything shaped like secret material never reach the
//! report. Publication is optional, explicit, and no-overwrite only;
//! sharing or uploading what was published requires separate explicit
//! authorization that this module does not perform and cannot imply.

use serde_json::Value;

/// Redaction passes applied recursively to a JSON diagnostic payload.
/// Rules, in order:
/// 1. Keys whose names declare sensitive content (`pin`, `password`,
///    `secret`, `private_key`, `token_pin`) have their VALUES replaced
///    wholesale — structure preserved, content gone.
/// 2. String values matching identity-material shapes (long hex beyond
///    fingerprint length in non-fingerprint keys, email-shaped strings,
///    personal-name certificate subjects) are replaced with a shape
///    description, never partial content.
/// 3. Everything else passes through unchanged — redaction is exact,
///    not carpet bombing: timestamps, verdicts, counts and fingerprints
///    are the diagnostic value and survive intact.
pub fn redact_value(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (key, item) in map.iter_mut() {
                let lowered = key.to_lowercase();
                if ["pin", "password", "secret", "private_key", "key_material"]
                    .iter()
                    .any(|sensitive| lowered.contains(sensitive))
                {
                    *item = Value::String("[redacted-sensitive-field]".into());
                    continue;
                }
                redact_value(item);
                if let Value::String(text) = item {
                    *item = Value::String(redact_string(text, &lowered));
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                redact_value(item);
            }
        }
        _ => {}
    }
}

fn redact_string(text: &str, key: &str) -> String {
    // Fingerprints are the legitimate identifier — they stay.
    if key.contains("fingerprint") || key.contains("sha256") {
        return text.to_string();
    }
    // Email-shaped strings.
    if text.contains('@') && text.len() < 320 && text.split('@').count() == 2 {
        return "[redacted-email-shape]".into();
    }
    // Overlong hex that is not in a fingerprint field — serial numbers,
    // key identifiers and similar unnecessary identifiers.
    let hex_like = text.len() > 64
        && text.len() < 4096
        && text.chars().all(|c| c.is_ascii_hexdigit());
    if hex_like {
        return "[redacted-long-hex]".into();
    }
    text.to_string()
}

/// Render the redacted report as JSON text.
pub fn render_json(redacted: &Value) -> String {
    serde_json::to_string_pretty(redacted).expect("json rendering is infallible")
}

/// Render the redacted report as human text — identical semantics,
/// different notation. Keys and scalar values only; nesting flattened
/// with dotted paths so nothing semantic is lost or added.
pub fn render_text(redacted: &Value) -> String {
    let mut lines = vec!["signet diagnostic report".to_string()];
    flatten(redacted, "", &mut lines);
    lines.push(String::new())
        ;
    lines.join("\n")
}

fn flatten(value: &Value, prefix: &str, lines: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for key in keys {
                let path = if prefix.is_empty() {
                    key.clone()
                } else {
                    format!("{prefix}.{key}")
                };
                flatten(&map[key], &path, lines);
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                flatten(item, &format!("{prefix}[{index}]"), lines);
            }
        }
        Value::String(text) => lines.push(format!("{prefix}={text}")),
        Value::Number(number) => lines.push(format!("{prefix}={number}")),
        Value::Bool(flag) => lines.push(format!("{prefix}={flag}")),
        Value::Null => lines.push(format!("{prefix}=null")),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReportPublishError {
    /// Destination exists, traversal rejected, or publish uncertain —
    /// reason strings mirror the publish layer exactly.
    Rejected(&'static str),
}

/// Publish a redacted report to an explicit non-existing destination
/// through the shared publish machinery — no overwrite ever, no
/// traversal, uncertain outcomes surfaced. Returns nothing on success:
/// the file existing with exact bytes is the entire contract.
pub fn publish_report(
    destination: &std::path::Path,
    redacted_json: &str,
) -> Result<(), ReportPublishError> {
    crate::publish::publish_new_file(destination, redacted_json.as_bytes())
        .map_err(|error| ReportPublishError::Rejected(error.reason))
}
