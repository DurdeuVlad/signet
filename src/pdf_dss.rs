//! PAdES B-LT document security store embedding: evidence collection
//! into an incremental PDF revision that preserves every prior byte.
//! The DSS dictionary carries certificate, CRL and OCSP evidence as
//! streams per the PAdES validation model; embedding never mutates or
//! rewrites any existing revision — the byte-preservation discipline is
//! the same one the signature writer proves. Honest scope: this is the
//! EVIDENCE-EMBEDDING mechanism only. It does not claim the result is a
//! conformant `pades-b-lt` profile — the spec requires an independent
//! conformance suite before that label may be used, and validation
//! policy, chain building and evidence freshness are separate slices.

#![cfg(windows)]

use lopdf::{Document, Object};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DssError {
    /// Encrypted input or a structure the incremental writer cannot
    /// extend — embedding never risks a partial rewrite.
    Unsupported,
    /// The evidence itself is structurally empty — an empty array
    /// would masquerade as validation information carrying nothing.
    EmptyEvidence,
    /// Platform entropy failure for the revision identifier.
    Entropy,
}

impl DssError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::Unsupported => "dss-unsupported-document",
            Self::EmptyEvidence => "dss-empty-evidence-never-silent",
            Self::Entropy => "dss-entropy-unavailable",
        }
    }
}

/// Validation evidence for one embedding pass. Certificates, CRLs and
/// OCSP responses are raw DER blobs; at least one class must be
/// non-empty because an evidence-free DSS is a false claim.
pub struct Evidence<'a> {
    pub certificates: &'a [&'a [u8]],
    pub crls: &'a [&'a [u8]],
    pub ocsps: &'a [&'a [u8]],
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn random_bytes(count: usize) -> Result<Vec<u8>, DssError> {
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_VERIFYCONTEXT, CryptAcquireContextW, CryptGenRandom, CryptReleaseContext,
        PROV_RSA_FULL,
    };
    let mut provider = 0usize;
    let acquired = unsafe {
        CryptAcquireContextW(
            &mut provider,
            std::ptr::null(),
            std::ptr::null(),
            PROV_RSA_FULL,
            CRYPT_VERIFYCONTEXT,
        )
    };
    if acquired == 0 {
        return Err(DssError::Entropy);
    }
    let mut buffer = vec![0u8; count];
    let generated = unsafe { CryptGenRandom(provider, count as u32, buffer.as_mut_ptr()) };
    unsafe {
        CryptReleaseContext(provider, 0);
    }
    if generated == 0 {
        return Err(DssError::Entropy);
    }
    Ok(buffer)
}

/// Embed validation evidence as a DSS in a new incremental revision.
/// Output = input bytes verbatim + appended revision; nothing before
/// the append point changes, which is what preserves earlier
/// signatures and timestamps cryptographically.
pub fn embed_dss(input: &[u8], evidence: &Evidence<'_>) -> Result<Vec<u8>, DssError> {
    if evidence.certificates.is_empty() && evidence.crls.is_empty() && evidence.ocsps.is_empty() {
        return Err(DssError::EmptyEvidence);
    }
    let document = Document::load_mem(input).map_err(|_| DssError::Unsupported)?;
    if document.trailer.has(b"Encrypt") {
        return Err(DssError::Unsupported);
    }
    let root = document
        .trailer
        .get(b"Root")
        .ok()
        .and_then(|object| object.as_reference().ok())
        .ok_or(DssError::Unsupported)?;
    let info = document
        .trailer
        .get(b"Info")
        .ok()
        .and_then(|object| object.as_reference().ok());

    // Object allocation: evidence streams first, then the DSS
    // dictionary, then the rewritten catalog — fresh ids throughout
    // because every object here is new or shadowed, never relocated.
    let mut next_id = document.max_id + 1;
    let mut allocate = || {
        let id = (next_id, 0u16);
        next_id += 1;
        id
    };

    // Serialize evidence arrays: each blob becomes a stream object
    // carrying raw DER bytes, referenced from the matching array.
    let mut objects: Vec<((u32, u16), Vec<u8>)> = Vec::new();
    let mut stream_array = |blobs: &[&[u8]],
                            objects: &mut Vec<((u32, u16), Vec<u8>)>,
                            allocate: &mut dyn FnMut() -> (u32, u16)|
     -> String {
        let mut refs = String::from("[");
        for blob in blobs {
            let id = allocate();
            let mut stream = format!("<< /Length {} >>\nstream\n", blob.len()).into_bytes();
            stream.extend_from_slice(blob);
            stream.extend_from_slice(b"\nendstream");
            objects.push((id, stream));
            refs.push_str(&format!(" {} {} R", id.0, id.1));
        }
        refs.push_str(" ]");
        refs
    };

    let certs_array = stream_array(evidence.certificates, &mut objects, &mut allocate);
    let crls_array = stream_array(evidence.crls, &mut objects, &mut allocate);
    let ocsps_array = stream_array(evidence.ocsps, &mut objects, &mut allocate);

    let dss_id = allocate();
    let mut dss_body = String::from("<< /Type /DSS");
    if !evidence.certificates.is_empty() {
        dss_body.push_str(&format!(" /Certs {certs_array}"));
    }
    if !evidence.crls.is_empty() {
        dss_body.push_str(&format!(" /CRLs {crls_array}"));
    }
    if !evidence.ocsps.is_empty() {
        dss_body.push_str(&format!(" /OCSPs {ocsps_array}"));
    }
    dss_body.push_str(" >>");
    objects.push((dss_id, dss_body.into_bytes()));

    // The catalog must be re-written with the /DSS entry; it shadows
    // the prior catalog object id per incremental-update rules.
    let catalog = document
        .get_object(root)
        .map_err(|_| DssError::Unsupported)?
        .as_dict()
        .map_err(|_| DssError::Unsupported)?
        .clone();
    let mut entries = catalog;
    entries.set("DSS", Object::Reference(dss_id));
    let mut catalog_body = String::from("<<");
    for (key, value) in entries.iter() {
        catalog_body.push_str(&format!(
            " /{} {}",
            String::from_utf8_lossy(key),
            serialize_object(value)?
        ));
    }
    catalog_body.push_str(" >>");
    objects.push((root, catalog_body.into_bytes()));

    let highest_id = next_id - 1;
    let permanent_id = document
        .trailer
        .get(b"ID")
        .ok()
        .and_then(|object| object.as_array().ok())
        .and_then(|array| array.first())
        .and_then(|object| object.as_str().ok())
        .map(|bytes| bytes.to_vec());
    let fresh_id = random_bytes(16)?;

    // Append the revision: objects in ascending id order, contiguous
    // xref runs, trailer chaining /Prev exactly as the signing writer.
    let mut bytes = input.to_vec();
    if !bytes.last().is_some_and(|byte| byte.is_ascii_whitespace()) {
        bytes.push(b'\n');
    }
    objects.sort_by_key(|(id, _)| id.0);
    let mut offsets: Vec<((u32, u16), usize)> = Vec::new();
    for (id, body) in &objects {
        offsets.push((*id, bytes.len()));
        bytes.extend_from_slice(format!("{} {} obj\n", id.0, id.1).as_bytes());
        bytes.extend_from_slice(body);
        bytes.extend_from_slice(b"\nendobj\n");
    }

    let xref_start = bytes.len();
    bytes.extend_from_slice(b"xref\n");
    let mut index = 0;
    while index < offsets.len() {
        let mut end = index;
        while end + 1 < offsets.len() && offsets[end + 1].0.0 == offsets[end].0.0 + 1 {
            end += 1;
        }
        bytes.extend_from_slice(format!("{} {}\n", offsets[index].0.0, end - index + 1).as_bytes());
        for ((_, generation), offset) in &offsets[index..=end] {
            bytes.extend_from_slice(format!("{offset:010} {generation:05} n \n").as_bytes());
        }
        index = end + 1;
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
        .as_deref()
        .map(hex_encode)
        .unwrap_or_else(|| hex_encode(&fresh_id));
    trailer.push_str(&format!(
        " /ID [<{permanent_hex}> <{}>] >>\nstartxref\n{xref_start}\n%%EOF\n",
        hex_encode(&fresh_id),
    ));
    bytes.extend_from_slice(trailer.as_bytes());
    Ok(bytes)
}

fn serialize_object(object: &Object) -> Result<String, DssError> {
    Ok(match object {
        Object::Null => "null".to_string(),
        Object::Boolean(value) => value.to_string(),
        Object::Integer(value) => value.to_string(),
        Object::Real(value) => format!("{value:?}"),
        Object::Name(name) => format!("/{}", String::from_utf8_lossy(name)),
        Object::String(bytes, _) => format!("<{}>", hex_encode(bytes)),
        Object::Reference(id) => format!("{} {} R", id.0, id.1),
        Object::Array(items) => {
            let inner: Result<Vec<String>, _> = items.iter().map(serialize_object).collect();
            format!("[{}]", inner?.join(" "))
        }
        // Dictionaries and streams inside a catalog are rare and
        // shadowing them correctly needs full serialization — refuse
        // rather than emit a lossy approximation.
        _ => return Err(DssError::Unsupported),
    })
}
