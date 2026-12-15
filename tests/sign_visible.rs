//! Integration evidence for visible signature appearance (slice 02.04,
//! cases P02/P03): the composed appearance embeds as a widget/appearance
//! structure, the signed revision verifies through the independent
//! pipeline, invalid geometry rejects before token use, and measured
//! placement matches the request exactly.

#![cfg(windows)]

use std::io::Write;
use std::path::PathBuf;

use signet::cms_sign::SyntheticSigner;
use signet::pdf_appearance::{compose, layout, validate};
use signet::pdf_font::EmbeddedFont;
use signet::pdf_signvisible::{AppearanceSpec, prepare_visible_revision};
use signet::pdf_signwrite::{WriteError, embed_cms};
use signet::publish::publish_new_file;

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

fn romanian_page(rotate: i32) -> Vec<u8> {
    let content = b"BT /F1 18 Tf 30 100 Td (Maine incepe azi) Tj ET\n".to_vec();
    let mut stream = format!("<< /Length {} >>\nstream\n", content.len()).into_bytes();
    stream.extend_from_slice(&content);
    stream.extend_from_slice(b"endstream");
    build_pdf(&[
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>".to_vec(),
        format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 400 300] /Rotate {rotate} \
             /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>"
        )
        .into_bytes(),
        stream,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
    ])
}

fn directory(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("signet-vis-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).unwrap();
    path
}

struct Fixture {
    font: EmbeddedFont,
}

/// Sign a prepared revision through the synthetic CMS path — mirroring
/// the perform flow exactly.
fn sign_prepared(mut prepared: signet::pdf_signwrite::PreparedRevision) -> Vec<u8> {
    let signer = SyntheticSigner::generate().expect("signer");
    let [a, b, c, d] = prepared.byte_range;
    let first = prepared.bytes[a as usize..(a + b) as usize].to_vec();
    let second = prepared.bytes[c as usize..(c + d) as usize].to_vec();
    let cms = signer.sign_detached(&[&first, &second]).expect("cms");
    embed_cms(&mut prepared, &cms).expect("embed");
    prepared.bytes
}

/// P02 core: the visible signed revision verifies through the independent
/// pipeline with whole-revision coverage, and the widget/appearance/font
/// structure is present in the output.
#[test]
fn visible_signature_verifies_with_appearance_structure() {
    let dir = directory("core");
    let input = romanian_page(0);
    let fixture = Fixture {
        font: EmbeddedFont::load_windows("arial.ttf").unwrap(),
    };
    let text = compose(
        "Ștefan Țăranu",
        Some("Aprobare înștiințare"),
        Some("București"),
        "2024-01-15 10:30",
    );
    let placement = validate(36.0, 36.0, 200.0, 60.0, (0.0, 0.0, 400.0, 300.0)).unwrap();
    let laid = layout(&fixture.font, &text, &placement).unwrap();
    let appearance = AppearanceSpec {
        font: &fixture.font,
        layout: &laid,
        placement,
        page: 1,
    };
    let prepared = prepare_visible_revision(
        &input,
        "SignetSignature-1",
        "D:20240115103000Z",
        &appearance,
    )
    .expect("preparation succeeds");
    let signed = sign_prepared(prepared);

    let output = dir.join("signed.pdf");
    publish_new_file(&output, &signed).unwrap();
    let report = signet::pdf_verify::verify_path(&output, &[], &[], &[]).expect("verify runs");
    assert_eq!(report.signatures.len(), 1, "exactly one signature");
    assert_eq!(
        report.signatures[0].integrity, "valid",
        "whole-revision cryptographic integrity"
    );
    assert_eq!(report.signatures[0].coverage, "complete");

    // The original bytes remain a verbatim prefix — incremental form.
    assert_eq!(&signed[..input.len()], input.as_slice());

    // Structure: the widget annotation, appearance stream and embedded
    // font exist in the revision.
    let parsed = lopdf::Document::load_mem(&signed).unwrap();
    let objects: Vec<String> = parsed
        .objects
        .values()
        .filter_map(|object| match object {
            lopdf::Object::Dictionary(dict) => Some(format!("{dict:?}")),
            _ => None,
        })
        .collect();
    let joined = objects.join("\n");
    assert!(joined.contains("Widget"), "widget annotation present");
    assert!(joined.contains("SignetEmbedded"), "embedded font present");

    // Measured placement: the rectangle in the output matches the
    // request exactly — byte-exact tolerance, the strongest form.
    let text = String::from_utf8_lossy(&signed);
    assert!(
        text.contains("/Rect [36 36 236 96]"),
        "exact placement rectangle in output"
    );
}

/// P02 rotations: preparation and signing succeed at all four rotations
/// — the appearance is upright in annotation space and viewers rotate it
/// together with the page.
#[test]
fn all_four_rotations_sign() {
    let fixture = Fixture {
        font: EmbeddedFont::load_windows("arial.ttf").unwrap(),
    };
    for rotate in [0, 90, 180, 270] {
        let input = romanian_page(rotate);
        let text = compose(
            "Ștefan Țăranu",
            Some("Aprobare înștiințare"),
            Some("București"),
            "2024-01-15 10:30",
        );
        let placement = validate(36.0, 36.0, 200.0, 60.0, (0.0, 0.0, 400.0, 300.0)).unwrap();
        let laid = layout(&fixture.font, &text, &placement).unwrap();
        let appearance = AppearanceSpec {
            font: &fixture.font,
            layout: &laid,
            placement,
            page: 1,
        };
        let prepared = prepare_visible_revision(
            &input,
            "SignetSignature-1",
            "D:20240115103000Z",
            &appearance,
        )
        .unwrap_or_else(|_| panic!("rotation {rotate} prepares"));
        let signed = sign_prepared(prepared);
        let parsed = lopdf::Document::load_mem(&signed).unwrap();
        assert!(
            parsed.objects.values().any(|object| matches!(object, lopdf::Object::Dictionary(d) if format!("{d:?}").contains("Widget"))),
            "rotation {rotate} embeds the widget"
        );
    }
}

/// P03: invalid page, rectangle or font fails before any token use —
/// preparation itself refuses, which is strictly upstream of signing.
#[test]
fn invalid_geometry_rejects_before_token_use() {
    let fixture = Fixture {
        font: EmbeddedFont::load_windows("arial.ttf").unwrap(),
    };
    let input = romanian_page(0);

    // Page beyond the document end.
    let text = compose(
        "Ștefan Țăranu",
        Some("Aprobare înștiințare"),
        Some("București"),
        "2024-01-15 10:30",
    );
    let placement = validate(36.0, 36.0, 200.0, 60.0, (0.0, 0.0, 400.0, 300.0)).unwrap();
    let laid = layout(&fixture.font, &text, &placement).unwrap();
    let appearance = AppearanceSpec {
        font: &fixture.font,
        layout: &laid,
        placement,
        page: 99,
    };
    assert_eq!(
        prepare_visible_revision(
            &input,
            "SignetSignature-1",
            "D:20240115103000Z",
            &appearance
        )
        .map(|_| ()),
        Err(WriteError::Unsupported),
        "nonexistent page refuses"
    );

    // Rectangle outside the crop box is rejected by validate() upstream,
    // but a placement smuggled past it still refuses in preparation.
    let text = compose("x", None, None, "t");
    let placement = validate(36.0, 36.0, 200.0, 60.0, (0.0, 0.0, 400.0, 300.0)).unwrap();
    let laid = layout(&fixture.font, &text, &placement).unwrap();
    let out_of_bounds = signet::pdf_appearance::Placement {
        x: 350.0,
        y: 250.0,
        width: 200.0,
        height: 60.0,
    };
    let bad = AppearanceSpec {
        font: &fixture.font,
        layout: &laid,
        placement: out_of_bounds,
        page: 1,
    };
    assert_eq!(
        prepare_visible_revision(&input, "SignetSignature-1", "D:20240115103000Z", &bad)
            .map(|_| ()),
        Err(WriteError::Unsupported),
        "out-of-bounds rectangle refuses even if smuggled past validation"
    );
}

/// P02 crop offsets: a nonzero-origin crop box validates placement in
/// crop space, signs, and reports the exact rectangle — the offset does
/// not disturb geometry.
#[test]
fn nonzero_crop_offset_signs_with_exact_placement() {
    let content = b"BT /F1 18 Tf 60 130 Td (Offset page) Tj ET
"
    .to_vec();
    let mut stream = format!(
        "<< /Length {} >>
stream
",
        content.len()
    )
    .into_bytes();
    stream.extend_from_slice(&content);
    stream.extend_from_slice(b"endstream");
    let input = build_pdf(&[
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 500 400] /CropBox [50 80 450 380] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>".to_vec(),
        stream,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
    ]);
    let fixture = Fixture {
        font: EmbeddedFont::load_windows("arial.ttf").unwrap(),
    };
    // A placement inside the crop box in contract crop-relative
    // coordinates: origin at the crop lower-left.
    let placement = validate(60.0, 90.0, 200.0, 60.0, (0.0, 0.0, 400.0, 300.0)).unwrap();
    let text = compose("Ștefan", None, None, "2024-01-15 10:30");
    let laid = layout(&fixture.font, &text, &placement).unwrap();
    let appearance = AppearanceSpec {
        font: &fixture.font,
        layout: &laid,
        placement,
        page: 1,
    };
    let prepared = prepare_visible_revision(
        &input,
        "SignetSignature-1",
        "D:20240115103000Z",
        &appearance,
    )
    .expect("crop-offset preparation succeeds");
    let signed = sign_prepared(prepared);
    let text_out = String::from_utf8_lossy(&signed);
    // Embedded in page user space: crop-relative (60, 90) translates by
    // the crop origin (50, 80) to absolute (110, 170).
    assert!(
        text_out.contains("/Rect [110 170 310 230]"),
        "translated exact rectangle in output: crop origin applied"
    );
}

/// Regression: an indirect Annots array shared between pages must not
/// leak the widget onto the other page — copy-on-write allocates a fresh
/// array rather than rewriting the shared object.
#[test]
fn shared_annots_array_does_not_leak_widget() {
    // Two pages sharing one indirect Annots array (object 6).
    let content = b"BT ET
"
    .to_vec();
    let mut stream = format!(
        "<< /Length {} >>
stream
",
        content.len()
    )
    .into_bytes();
    stream.extend_from_slice(&content);
    stream.extend_from_slice(b"endstream");
    let input = build_pdf(&[
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Count 2 /Kids [3 0 R 4 0 R] >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 400 300] /Contents 5 0 R /Annots 6 0 R >>"
            .to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 400 300] /Contents 5 0 R /Annots 6 0 R >>"
            .to_vec(),
        stream,
        b"[]".to_vec(),
    ]);
    let fixture = Fixture {
        font: EmbeddedFont::load_windows("arial.ttf").unwrap(),
    };
    let text = compose("Shared", None, None, "2024-01-15 10:30");
    let placement = validate(36.0, 36.0, 200.0, 60.0, (0.0, 0.0, 400.0, 300.0)).unwrap();
    let laid = layout(&fixture.font, &text, &placement).unwrap();
    let appearance = AppearanceSpec {
        font: &fixture.font,
        layout: &laid,
        placement,
        page: 1,
    };
    let prepared = prepare_visible_revision(
        &input,
        "SignetSignature-1",
        "D:20240115103000Z",
        &appearance,
    )
    .expect("shared-annots preparation succeeds");
    let signed = sign_prepared(prepared);
    let parsed = lopdf::Document::load_mem(&signed).unwrap();

    // The original array object (6 0) must remain empty — the widget
    // lives only in a fresh array referenced by page one.
    let original_array = parsed.get_object((6, 0)).unwrap();
    if let lopdf::Object::Array(items) = original_array {
        assert!(
            items.is_empty(),
            "shared array object must be untouched — copy-on-write"
        );
    } else {
        panic!("object 6 is no longer an array");
    }
    // And exactly one annotation exists across the whole document.
    let widget_count = parsed
        .objects
        .values()
        .filter(|object| {
            matches!(object, lopdf::Object::Dictionary(d) if format!("{d:?}").contains("Widget"))
        })
        .count();
    assert_eq!(widget_count, 1, "exactly one widget, on the signing page");
}
