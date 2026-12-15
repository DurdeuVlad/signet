//! Acceptance evidence for DSS embedding (issue #23 arc, slice A):
//! prior revisions preserved byte-exact, evidence streams embedded and
//! independently readable, empty evidence never silently embedded.
//! This is the mechanism slice — no pades-b-lt conformance claim.

#![cfg(windows)]

use signet::pdf_dss::{DssError, Evidence, embed_dss};

fn tiny_pdf() -> Vec<u8> {
    use lopdf::{Document, Object, dictionary};
    let mut doc = Document::with_version("1.5");
    let pages_id = doc.new_object_id();
    let catalog = dictionary! { "Type" => "Catalog", "Pages" => Object::Reference(pages_id) };
    let catalog_id = doc.add_object(Object::Dictionary(catalog));
    let page_id = doc.new_object_id();
    let page = dictionary! { "Type" => "Page", "Parent" => Object::Reference(pages_id), "MediaBox" => vec![0.into(), 0.into(), 200.into(), 200.into()] };
    doc.objects.insert(page_id, Object::Dictionary(page));
    let pages = dictionary! { "Type" => "Pages", "Kids" => vec![Object::Reference(page_id)], "Count" => 1i64 };
    doc.objects.insert(pages_id, Object::Dictionary(pages));
    doc.trailer.set("Root", Object::Reference(catalog_id));
    let mut bytes = Vec::new();
    doc.save_to(&mut bytes).unwrap();
    bytes
}

fn synthetic_der(seed: u8, len: usize) -> Vec<u8> {
    // DER-shaped synthetic evidence: SEQUENCE tag plus length plus
    // deterministic content — structurally plausible, entirely fake.
    let mut blob = vec![0x30, len as u8];
    blob.extend((0..len).map(|index| seed.wrapping_add(index as u8)));
    blob
}

#[test]
fn embedding_preserves_prior_bytes_and_evidence_reads_back() {
    let input = tiny_pdf();
    let cert = synthetic_der(1, 40);
    let crl = synthetic_der(2, 30);
    let ocsp = synthetic_der(3, 20);
    let evidence = Evidence {
        certificates: &[&cert],
        crls: &[&crl],
        ocsps: &[&ocsp],
    };
    let output = embed_dss(&input, &evidence).expect("embedding succeeds");

    // Byte preservation: the entire input rides verbatim at the head
    // of the output — earlier revisions are untouchable by construction.
    assert!(
        output.len() > input.len(),
        "the output is strictly larger — an increment, not a rewrite"
    );
    assert_eq!(
        &output[..input.len()],
        input.as_slice(),
        "every prior byte preserved verbatim — earlier signatures stay valid"
    );

    // Independent read-back: parse the output as a PDF and walk the
    // DSS structure — the evidence must be present and byte-exact.
    let reparsed = lopdf::Document::load_mem(&output).expect("output reparses as valid PDF");
    let root_ref = reparsed
        .trailer
        .get(b"Root")
        .unwrap()
        .as_reference()
        .unwrap();
    let catalog = reparsed.get_object(root_ref).unwrap().as_dict().unwrap();
    let dss_ref = catalog
        .get(b"DSS")
        .expect("catalog carries DSS")
        .as_reference()
        .expect("DSS is a reference");
    let dss = reparsed.get_object(dss_ref).unwrap().as_dict().unwrap();
    for (key, expected) in [
        (b"Certs".as_slice(), &cert),
        (b"CRLs".as_slice(), &crl),
        (b"OCSPs".as_slice(), &ocsp),
    ] {
        let array = dss
            .get(key)
            .expect("evidence array present")
            .as_array()
            .unwrap();
        assert_eq!(array.len(), 1, "one evidence item embedded");
        let stream_ref = array[0].as_reference().unwrap();
        let stream = reparsed
            .get_object(stream_ref)
            .unwrap()
            .as_stream()
            .unwrap();
        assert_eq!(
            &stream.content, expected,
            "evidence bytes round-trip byte-exact through the incremental revision"
        );
    }
}

#[test]
fn empty_evidence_and_double_embedding_behave_honestly() {
    let input = tiny_pdf();
    let empty = Evidence {
        certificates: &[],
        crls: &[],
        ocsps: &[],
    };
    assert_eq!(
        embed_dss(&input, &empty).err(),
        Some(DssError::EmptyEvidence),
        "evidence-free embedding refuses — a DSS carrying nothing is a false claim"
    );

    // Composition: a second embedding pass over an embedded document
    // still preserves everything — evidence accretion across revisions
    // is the B-LT maintenance shape.
    let cert = synthetic_der(7, 24);
    let first = embed_dss(
        &input,
        &Evidence {
            certificates: &[&cert],
            crls: &[],
            ocsps: &[],
        },
    )
    .unwrap();
    let second = embed_dss(
        &first,
        &Evidence {
            certificates: &[&cert],
            crls: &[],
            ocsps: &[],
        },
    )
    .expect("a second DSS increment embeds");
    assert_eq!(
        &second[..first.len()],
        first.as_slice(),
        "second pass preserves the first revision byte-exact"
    );
    lopdf::Document::load_mem(&second).expect("double-embedded output still parses");
}

#[test]
fn missing_evidence_classes_embed_only_what_exists() {
    let input = tiny_pdf();
    // Only OCSP evidence: the arrays for absent classes must not
    // appear at all — missing evidence is distinguishable, never
    // represented by empty arrays masquerading as checked-and-empty.
    let ocsp = synthetic_der(9, 16);
    let output = embed_dss(
        &input,
        &Evidence {
            certificates: &[],
            crls: &[],
            ocsps: &[&ocsp],
        },
    )
    .unwrap();
    let reparsed = lopdf::Document::load_mem(&output).unwrap();
    let root_ref = reparsed
        .trailer
        .get(b"Root")
        .unwrap()
        .as_reference()
        .unwrap();
    let catalog = reparsed.get_object(root_ref).unwrap().as_dict().unwrap();
    let dss_ref = catalog.get(b"DSS").unwrap().as_reference().unwrap();
    let dss = reparsed.get_object(dss_ref).unwrap().as_dict().unwrap();
    assert!(dss.get(b"OCSPs").is_ok(), "present evidence class appears");
    assert!(
        dss.get(b"Certs").is_err(),
        "absent evidence classes are absent — separate-missing-reporting stays possible"
    );
    assert!(dss.get(b"CRLs").is_err(), "same for CRLs");
}
