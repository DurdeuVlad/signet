//! Minimal X.509 certificate parsing for key-usage analysis (slice 06.01).
//!
//! Encryption capability must never be inferred from a signing
//! certificate: the keyUsage extension bits are the only honest signal.
//! This is a deliberately narrow DER reader — it walks exactly the
//! certificate structure needed to reach the extensions and extracts
//! keyUsage (2.5.29.15). Everything outside the supported shape fails
//! closed rather than guessing.

/// Key usage bits per RFC 5280.
pub mod key_usage_bits {
    pub const DIGITAL_SIGNATURE: u8 = 0x80;
    pub const NON_REPUDIATION: u8 = 0x40;
    pub const KEY_ENCIPHERMENT: u8 = 0x20;
    pub const DATA_ENCIPHERMENT: u8 = 0x10;
    pub const KEY_AGREEMENT: u8 = 0x08;
}

/// The extracted key usage signal from one certificate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyUsage {
    /// keyUsage extension present with these first-byte bits. Usage bits
    /// beyond the first byte are rare in practice; the encryption-relevant
    /// bits all live in byte one.
    Present(u8),
    /// No keyUsage extension — capability is indeterminate per RFC 5280,
    /// never assumed. Honest callers treat this as unusable for policy.
    Absent,
    /// Certificate structure outside the supported shape.
    Unsupported,
}

impl KeyUsage {
    /// Whether encryption use is signaled: keyEncipherment, dataEncipherment
    /// or keyAgreement present. A signing-only certificate never qualifies —
    /// digitalSignature and nonRepudiation are not encryption capability.
    pub fn encryption_capable(self) -> bool {
        match self {
            Self::Present(bits) => {
                bits & (key_usage_bits::KEY_ENCIPHERMENT
                    | key_usage_bits::DATA_ENCIPHERMENT
                    | key_usage_bits::KEY_AGREEMENT)
                    != 0
            }
            Self::Absent | Self::Unsupported => false,
        }
    }

    /// Whether the only signaled uses are signing uses — the exact
    /// certificate shape that must not infer encryption capability.
    pub fn signing_only(self) -> bool {
        match self {
            Self::Present(bits) => {
                bits & (key_usage_bits::DIGITAL_SIGNATURE | key_usage_bits::NON_REPUDIATION) != 0
                    && bits
                        & (key_usage_bits::KEY_ENCIPHERMENT
                            | key_usage_bits::DATA_ENCIPHERMENT
                            | key_usage_bits::KEY_AGREEMENT)
                        == 0
            }
            Self::Absent | Self::Unsupported => false,
        }
    }
}

/// One DER element's header: tag byte, content offset and content length.
struct Element {
    tag: u8,
    content: usize,
    length: usize,
}

/// Parse one DER element header at `at`. Only definite-form lengths —
/// X.509 never uses indefinite form.
fn element(data: &[u8], at: usize) -> Option<(Element, usize)> {
    let tag = *data.get(at)?;
    let mut cursor = at + 1;
    let first = *data.get(cursor)?;
    cursor += 1;
    let length = if first & 0x80 == 0 {
        first as usize
    } else {
        let count = (first & 0x7F) as usize;
        if count == 0 || count > 4 {
            return None;
        }
        let mut value = 0usize;
        for _ in 0..count {
            value = value.checked_shl(8)? | (*data.get(cursor)? as usize);
            cursor += 1;
        }
        value
    };
    Some((
        Element {
            tag,
            content: cursor,
            length,
        },
        cursor.checked_add(length)?,
    ))
}

/// Iterate the children of a constructed element.
fn children<'a>(data: &'a [u8], parent: &Element) -> impl Iterator<Item = (Element, usize)> + 'a {
    let mut cursor = parent.content;
    let limit = parent.content + parent.length;
    std::iter::from_fn(move || {
        if cursor >= limit {
            return None;
        }
        let (child, next) = element(data, cursor)?;
        if next > limit {
            return None;
        }
        cursor = next;
        Some((child, next))
    })
}

const OID_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x0F];

/// Extract the keyUsage signal from a DER-encoded certificate.
pub fn key_usage(certificate: &[u8]) -> KeyUsage {
    extract(certificate).unwrap_or(KeyUsage::Unsupported)
}

fn extract(certificate: &[u8]) -> Option<KeyUsage> {
    // Size is not validity: only the structural walk decides. The upper
    // cap is a resource bound, nothing more.
    if certificate.len() > 1 << 20 {
        return None;
    }
    // Certificate SEQUENCE → first child is TBSCertificate.
    let (outer, _) = element(certificate, 0)?;
    if outer.tag != 0x30 {
        return None;
    }
    let mut top = children(certificate, &outer);
    let (tbs, _) = top.next()?;
    if tbs.tag != 0x30 {
        return None;
    }
    // Walk TBS children: optional [0] version, then fixed fields, looking
    // for the [3] extensions context tag. Truncation must not masquerade
    // as absence — track whether the walk consumed the TBS exactly.
    let mut tbs_cursor = tbs.content;
    let tbs_limit = tbs.content + tbs.length;
    let mut tbs_complete = false;
    let mut scan: Vec<Element> = Vec::new();
    while tbs_cursor < tbs_limit {
        match element(certificate, tbs_cursor) {
            Some((child, next)) if next <= tbs_limit => {
                scan.push(child);
                tbs_cursor = next;
            }
            _ => break,
        }
        if tbs_cursor == tbs_limit {
            tbs_complete = true;
        }
    }
    if tbs_cursor == tbs_limit {
        tbs_complete = true;
    }
    if !tbs_complete {
        return None;
    }
    for child in scan {
        if child.tag == 0xA3 {
            // [3] EXPLICIT Extensions → inner SEQUENCE OF Extension.
            let mut inner = children(certificate, &child);
            let (sequence, _) = inner.next()?;
            if sequence.tag != 0x30 {
                return None;
            }
            let mut found = KeyUsage::Absent;
            for (extension, _) in children(certificate, &sequence) {
                if extension.tag != 0x30 {
                    continue;
                }
                let mut parts = children(certificate, &extension);
                if let Some((oid, _)) = parts.next()
                    && oid.tag == 0x06
                    && certificate.get(oid.content..oid.content + oid.length) == Some(OID_KEY_USAGE)
                {
                    // Value is the last OCTET STRING child; the
                    // optional critical BOOLEAN may sit between.
                    for (part, _) in parts {
                        if part.tag == 0x04 {
                            // The extension value is an OCTET STRING
                            // wrapping the extension's own DER — here
                            // a BIT STRING.
                            let inner = element(certificate, part.content);
                            let bitstring = if let Some((inner_el, _)) = inner {
                                inner_el
                            } else {
                                return Some(KeyUsage::Unsupported);
                            };
                            if bitstring.tag != 0x03 || bitstring.length < 2 {
                                return Some(KeyUsage::Unsupported);
                            }
                            // First content byte is the unused-bits
                            // count; the second is the first usage byte.
                            let bits = *certificate.get(bitstring.content + 1)?;
                            found = KeyUsage::Present(bits);
                        }
                    }
                }
            }
            return Some(found);
        }
    }
    // No extensions block at all — v1 certificate shape.
    Some(KeyUsage::Absent)
}
