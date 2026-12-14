//! Acceptance evidence for DSS validation (issue #23 arc, slice B):
//! missing evidence reports separately per class, embedded certs parse
//! through the platform, chain closure against byte-exact anchors is
//! proven through the Windows chain engine — and the negative case
//! (no anchor closure) reports distinctly rather than passing silently.

#![cfg(windows)]

use signet::cms_sign::SyntheticSigner;
use signet::pdf_dss::{Evidence, embed_dss};
use signet::pdf_dss_validate::validate_dss;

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

#[test]
fn validation_reports_missing_classes_separately_and_chains_anchor() {
    let signer = SyntheticSigner::generate().unwrap();
    let cert = signer.certificate_der();
    let input = tiny_pdf();
    let embedded = embed_dss(
        &input,
        &Evidence {
            certificates: &[&cert],
            crls: &[],
            ocsps: &[],
        },
    )
    .unwrap();

    // Anchored byte-exact: the self-signed cert is its own anchor.
    let anchored = validate_dss(&embedded, std::slice::from_ref(&cert)).expect("validates");
    assert!(anchored.dss_present, "DSS detected");
    assert!(anchored.certificates.present, "cert class present");
    assert_eq!(anchored.certificates.count, 1);
    assert!(
        !anchored.crls.present && !anchored.ocsps.present,
        "missing classes report ABSENT distinctly — never conflated with present"
    );
    assert_eq!(anchored.crls.count, 0);
    let verdict = &anchored.certificate_verdicts[0];
    assert!(verdict.parses, "embedded cert parses through the platform");
    assert!(verdict.self_signed, "synthetic fixture is self-signed");
    assert!(
        verdict.chains_to_anchor,
        "platform chain engine closes against the byte-exact anchor"
    );

    // Negative: same evidence, EMPTY anchor policy — closure must fail.
    // This proves the positive result is real authentication, not a
    // vacuous pass.
    let unanchored = validate_dss(&embedded, &[]).expect("validates structurally");
    assert!(
        !unanchored.certificate_verdicts[0].chains_to_anchor,
        "without anchors there is no closure — authentication is real, not vacuous"
    );
    assert!(
        unanchored.certificate_verdicts[0].parses,
        "parse validity is independent of anchoring — layers separate"
    );
}

#[test]
fn absent_dss_and_foreign_anchor_report_distinctly() {
    let input = tiny_pdf();
    // No DSS at all: the absent-DSS shape reports without error.
    let bare = validate_dss(&input, &[]).expect("bare document validates structurally");
    assert!(!bare.dss_present, "absent DSS reported, not fabricated");
    assert!(!bare.certificates.present);
    assert!(bare.certificate_verdicts.is_empty());

    // Foreign anchor: a DIFFERENT self-signed cert as the only anchor —
    // byte-exact matching must refuse closure even though both are
    // valid self-signed certificates.
    let signer = SyntheticSigner::generate().unwrap();
    let foreign = SyntheticSigner::generate().unwrap();
    let cert = signer.certificate_der();
    let embedded = embed_dss(
        &input,
        &Evidence {
            certificates: &[&cert],
            crls: &[],
            ocsps: &[],
        },
    )
    .unwrap();
    let report = validate_dss(&embedded, &[foreign.certificate_der()]).unwrap();
    assert!(
        !report.certificate_verdicts[0].chains_to_anchor,
        "a foreign anchor never closes the chain — byte-exact discipline"
    );
}

