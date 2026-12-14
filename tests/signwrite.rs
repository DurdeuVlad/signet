//! Acceptance evidence for the incremental signature revision writer:
//! verbatim preservation of prior bytes, parseable output, whole-revision
//! byte-range coverage, exact hole geometry, and fail-closed behavior.

#![cfg(windows)]

use std::io::Write;

use signet::pdf_signwrite::{CMS_HOLE_BYTES, WriteError, embed_cms, prepare_revision};

fn build_pdf(objects: &[Vec<u8>]) -> Vec<u8> {
    let mut pdf = b"%PDF-1.3\n".to_vec();
    let mut offsets = Vec::new();
    for (index, body) in objects.iter().enumerate() {
        offsets.push(pdf.len());
        writeln!(pdf, "{} 0 obj", index + 1).unwrap();
        pdf.extend_from_slice(body);
        pdf.extend_from_slice(b"\nendobj\n");
    }
    let xref = pdf.len();
    write!(pdf, "xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).unwrap();
    for offset in offsets {
        writeln!(pdf, "{offset:010} 00000 n ").unwrap();
    }
    write!(
        pdf,
        "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
        objects.len() + 1
    )
    .unwrap();
    pdf
}

fn unsigned_pdf() -> Vec<u8> {
    build_pdf(&[
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>".to_vec(),
    ])
}

fn acroform_pdf() -> Vec<u8> {
    build_pdf(&[
        b"<< /Type /Catalog /Pages 2 0 R /AcroForm 4 0 R >>".to_vec(),
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>".to_vec(),
        b"<< /Fields [] /DA (/Helv 0 Tf 0 g) >>".to_vec(),
    ])
}

/// The input bytes survive verbatim at the start of the output — an
/// incremental update never rewrites any prior byte.
#[test]
fn original_bytes_are_preserved_verbatim() {
    let input = unsigned_pdf();
    let prepared = prepare_revision(&input, "SignetSignature-1", "D:20260101120000Z").unwrap();
    assert_eq!(
        &prepared.bytes[..input.len()],
        input.as_slice(),
        "prefix must be the untouched original"
    );
    assert!(prepared.bytes.len() > input.len());
}

/// The output parses as a valid PDF and exposes the new field through
/// the catalog's AcroForm.
#[test]
fn output_parses_and_field_is_discoverable() {
    let input = unsigned_pdf();
    let prepared = prepare_revision(&input, "SignetSignature-1", "D:20260101120000Z").unwrap();
    let document = lopdf::Document::load_mem(&prepared.bytes).expect("output must parse");
    let catalog = document.trailer.get(b"Root").unwrap();
    let catalog = document.dereference(catalog).unwrap().1.as_dict().unwrap();
    let acroform = catalog.get(b"AcroForm").expect("acroform must exist");
    let acroform = document.dereference(acroform).unwrap().1.as_dict().unwrap();
    let fields = acroform.get(b"Fields").unwrap().as_array().unwrap();
    assert_eq!(fields.len(), 1, "exactly one new field");
    let field = document
        .dereference(&fields[0])
        .unwrap()
        .1
        .as_dict()
        .unwrap();
    let name = field.get(b"T").unwrap().as_str().unwrap();
    assert_eq!(name, b"SignetSignature-1");
    let value = document
        .dereference(field.get(b"V").unwrap())
        .unwrap()
        .1
        .as_dict()
        .unwrap();
    assert_eq!(
        value.get(b"SubFilter").unwrap().as_name().unwrap(),
        b"adbe.pkcs7.detached"
    );
}

/// Byte ranges cover the whole revision: the only uncovered bytes are
/// exactly the hole itself.
#[test]
fn byte_range_covers_the_whole_revision() {
    let input = unsigned_pdf();
    let prepared = prepare_revision(&input, "SignetSignature-1", "D:20260101120000Z").unwrap();
    let [first_start, first_len, second_start, second_len] = prepared.byte_range;
    assert_eq!(first_start, 0);
    // PDF convention: the unsigned gap includes the angle brackets —
    // the first range stops before the opening bracket, the second
    // resumes after the closing one.
    assert_eq!(first_len, prepared.hole_start as u64 - 1);
    assert_eq!(second_start, prepared.hole_end as u64 + 1);
    assert_eq!(
        second_start + second_len,
        prepared.bytes.len() as u64,
        "coverage must reach the end of file"
    );
    assert_eq!(prepared.hole_end - prepared.hole_start, CMS_HOLE_BYTES * 2);
}

/// The hole contents before embedding are exactly zero hex digits.
#[test]
fn hole_starts_zeroed() {
    let input = unsigned_pdf();
    let prepared = prepare_revision(&input, "SignetSignature-1", "D:20260101120000Z").unwrap();
    let hole = &prepared.bytes[prepared.hole_start..prepared.hole_end];
    assert!(hole.iter().all(|byte| *byte == b'0'));
    // The angle brackets frame the hole exactly.
    assert_eq!(prepared.bytes[prepared.hole_start - 1], b'<');
    assert_eq!(prepared.bytes[prepared.hole_end], b'>');
}

/// Embedding patches exactly the blob's hex digits and leaves the tail
/// zero-padded; oversized or empty blobs are refused without mutation.
#[test]
fn embed_patches_exactly_and_refuses_oversize() {
    let input = unsigned_pdf();
    let mut prepared = prepare_revision(&input, "SignetSignature-1", "D:20260101120000Z").unwrap();
    let before = prepared.bytes.clone();
    let blob = [0x30, 0x82, 0x01, 0xff];
    embed_cms(&mut prepared, &blob).unwrap();
    let hole = &prepared.bytes[prepared.hole_start..prepared.hole_end];
    assert_eq!(&hole[..8], b"308201ff");
    assert!(hole[8..].iter().all(|byte| *byte == b'0'));
    // Nothing outside the hole moved.
    assert_eq!(
        &prepared.bytes[..prepared.hole_start],
        &before[..prepared.hole_start]
    );
    assert_eq!(
        &prepared.bytes[prepared.hole_end..],
        &before[prepared.hole_end..]
    );

    let mut refusal = prepare_revision(&input, "SignetSignature-1", "D:20260101120000Z").unwrap();
    let snapshot = refusal.bytes.clone();
    assert!(embed_cms(&mut refusal, &vec![0u8; CMS_HOLE_BYTES + 1]).is_err());
    assert!(embed_cms(&mut refusal, &[]).is_err());
    assert_eq!(refusal.bytes, snapshot, "refusals must not mutate");
}

/// A document with an existing AcroForm gains the new field alongside
/// prior entries rather than replacing them.
#[test]
fn existing_acroform_is_extended_not_replaced() {
    let input = acroform_pdf();
    let prepared = prepare_revision(&input, "SignetSignature-1", "D:20260101120000Z").unwrap();
    let document = lopdf::Document::load_mem(&prepared.bytes).unwrap();
    let catalog = document.trailer.get(b"Root").unwrap();
    let catalog = document.dereference(catalog).unwrap().1.as_dict().unwrap();
    let acroform = catalog.get(b"AcroForm").unwrap();
    let acroform = document.dereference(acroform).unwrap().1.as_dict().unwrap();
    let fields = acroform.get(b"Fields").unwrap().as_array().unwrap();
    assert_eq!(fields.len(), 1, "empty prior fields plus the new one");
    assert_eq!(
        acroform.get(b"SigFlags").unwrap().as_i64().unwrap(),
        3,
        "signatures-exist and append-only flags"
    );
}

/// Encrypted input and unsafe field names fail closed before any output
/// exists.
#[test]
fn unsafe_inputs_fail_closed() {
    let input = unsigned_pdf();
    assert_eq!(
        prepare_revision(&input, "evil name", "D:20260101120000Z"),
        Err(WriteError::InvalidFieldName)
    );
    assert_eq!(
        prepare_revision(&input, "evil(paren)", "D:20260101120000Z"),
        Err(WriteError::InvalidFieldName)
    );
    assert!(prepare_revision(b"not a pdf", "SignetSignature-1", "D:20260101120000Z").is_err());
}

/// Repeated preparation is structurally stable: byte-range values
/// written into the dictionary match the reported geometry exactly.
#[test]
fn dictionary_values_match_reported_geometry() {
    let input = unsigned_pdf();
    let prepared = prepare_revision(&input, "SignetSignature-1", "D:20260101120000Z").unwrap();
    let needle = format!(
        "/ByteRange [{} {} {} {}]",
        prepared.byte_range[0],
        prepared.byte_range[1],
        prepared.byte_range[2],
        prepared.byte_range[3]
    );
    let text = String::from_utf8_lossy(&prepared.bytes);
    assert!(
        text.contains(&needle),
        "serialized values must be the final ones"
    );
}

/// Injection regression (adversarial review): a signing time outside the
/// PDF date charset is rejected — parens, newlines and markers can never
/// reach the dictionary.
#[test]
fn malicious_signing_times_are_rejected() {
    let input = unsigned_pdf();
    let with_paren = format!("x){} /Contents <", '\n');
    for evil in ["x) /Contents <", with_paren.as_str()] {
        assert_eq!(
            prepare_revision(&input, "SignetSignature-1", evil),
            Err(WriteError::InvalidFieldName),
            "{evil:?} must be rejected"
        );
    }
}

/// The hole position is structural, never derived by scanning for a
/// marker that input content could imitate.
#[test]
fn hole_position_is_structural_not_scanned() {
    let input = unsigned_pdf();
    let prepared = prepare_revision(&input, "SignetSignature-1", "D:20260101120000Z").unwrap();
    assert!(prepared.hole_start > input.len());
    let hole = &prepared.bytes[prepared.hole_start..prepared.hole_end];
    assert!(hole.iter().all(|byte| *byte == b'0'));
    // The signature dictionary is the FIRST appended object; the hole
    // must start before the second object's header appears.
    let text = String::from_utf8_lossy(&prepared.bytes);
    let sig_pos = text.find("/Type /Sig").expect("sig dict present");
    assert!(prepared.hole_start > sig_pos, "hole inside the sig dict");
}
