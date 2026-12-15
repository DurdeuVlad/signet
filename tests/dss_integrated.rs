//! Integrated T05 evidence (issue #23 arc, slice C): a synthetically
//! signed PDF carries DSS evidence in a later revision; the signature
//! still verifies cryptographically, the evidence chains against its
//! anchor, missing classes report separately, and revocation blobs
//! report platform-parse status distinctly. Independent profile
//! conformance position is recorded honestly at the end of this file:
//! NO independent conformance suite exists for pades-b-lt output, so
//! the profile label remains unclaimed per the spec.

#![cfg(windows)]

use signet::cms_sign::SyntheticSigner;
use signet::pdf_dss::{Evidence, embed_dss};
use signet::pdf_dss_validate::validate_dss;
use signet::sign_perform::{PerformOutcome, perform_invisible_signing};

fn workspace(tag: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "signet-t05-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&path).unwrap();
    path
}

fn unsigned_pdf() -> Vec<u8> {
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

// DER helpers for the structural CRL fixture.
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if content.len() < 0x80 {
        out.push(content.len() as u8);
    } else {
        out.push(0x81);
        out.push(content.len() as u8);
    }
    out.extend_from_slice(content);
    out
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

/// A structurally-parseable synthetic CRL: correct X.509 CRL shape
/// (version, signature algorithm, issuer name, thisUpdate, signature)
/// with garbage signature bytes. The platform decoder validates the
/// STRUCTURE — which is all crl_parse_valid claims; signature
/// verification of CRLs requires CRL-issuance fixtures that do not
/// exist, and this test never pretends otherwise.
fn structural_crl() -> Vec<u8> {
    let sha256_with_rsa = tlv(
        0x06,
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b],
    );
    let algid = seq(&[&sha256_with_rsa, &tlv(0x05, &[])]);
    let version = tlv(0x02, &[1]);
    let empty_name = seq(&[]);
    let this_update = tlv(0x17, b"250101000000Z");
    let tbs = seq(&[&version, &algid, &empty_name, &this_update]);
    let garbage_signature = tlv(0x03, &[0x00, 0xaa, 0xbb, 0xcc]);
    seq(&[&tbs, &algid, &garbage_signature])
}

#[test]
fn signed_document_carries_evidence_without_breaking_signature() {
    let dir = workspace("t05");
    let input = unsigned_pdf();
    let signed_path = dir.join("signed.pdf");
    let outcome = perform_invisible_signing(&input, "SignetSignature-1", &signed_path);
    assert_eq!(outcome, PerformOutcome::Signed, "{outcome:?}");
    let signed = std::fs::read(&signed_path).unwrap();

    // Baseline: the signature verifies BEFORE evidence embedding.
    let before = signet::pdf_verify::verify_path(&signed_path, &[], &[], &[]).expect("verify runs");
    assert_eq!(before.signatures[0].integrity, "valid");

    // Embed the signer certificate plus revocation-shaped evidence.
    let signer = SyntheticSigner::generate().unwrap();
    let cert = signer.certificate_der();
    let crl = structural_crl();
    let embedded = embed_dss(
        &signed,
        &Evidence {
            certificates: &[&cert],
            crls: &[&crl],
            ocsps: &[],
        },
    )
    .expect("DSS embeds onto the signed revision");
    assert_eq!(
        &embedded[..signed.len()],
        signed.as_slice(),
        "the signed revision is byte-preserved under the evidence revision"
    );

    // THE core T05 proof: the signature still verifies through the
    // independent M01 pipeline AFTER evidence embedding — byte
    // preservation is cryptographic, not just structural.
    let embedded_path = dir.join("signed-with-evidence.pdf");
    std::fs::write(&embedded_path, &embedded).unwrap();
    let after =
        signet::pdf_verify::verify_path(&embedded_path, &[], &[], &[]).expect("verify runs");
    assert_eq!(
        after.signatures[0].integrity, "valid",
        "signature survives evidence embedding — preservation is cryptographic"
    );

    // Evidence validation: chains against the byte-exact anchor,
    // missing OCSP class reports separately, CRL structure parses.
    let report = validate_dss(&embedded, std::slice::from_ref(&cert)).expect("validates");
    assert!(report.dss_present);
    assert!(
        report.certificate_verdicts[0].chains_to_anchor,
        "embedded chain evidence authenticates against its anchor"
    );
    assert!(
        !report.ocsps.present,
        "missing revocation class reports separately"
    );
    assert!(report.crls.present, "CRL evidence present");
    assert_eq!(
        report.crls_parse_valid, 1,
        "structural CRL parses through the platform decoder"
    );
}

#[test]
fn garbage_crl_reports_parse_invalid_distinctly() {
    // Inverse control for the revocation layer: a blob that is not a
    // CRL at all must report parse-invalid — the parse-valid count is
    // real decoding, not a mirror of array membership.
    let signer = SyntheticSigner::generate().unwrap();
    let cert = signer.certificate_der();
    let input = unsigned_pdf();
    let garbage = b"not a crl not der at all".as_slice();
    let embedded = embed_dss(
        &input,
        &Evidence {
            certificates: &[&cert],
            crls: &[garbage],
            ocsps: &[],
        },
    )
    .unwrap();
    let report = validate_dss(&embedded, &[]).unwrap();
    assert!(report.crls.present, "the blob is present as evidence");
    assert_eq!(
        report.crls_parse_valid, 0,
        "garbage reports parse-invalid — presence never implies validity"
    );
}

// INDEPENDENT PROFILE VALIDATION POSITION (acceptance criterion 3),
// recorded honestly: no independent conformance suite exists for
// pades-b-lt output — neither in this repository nor as an integrated
// external validator. Per the slice-03 spec, the profile label is
// therefore UNCLAIMED: the machinery proves byte preservation,
// evidence embedding, chain closure and parse validity, but
// `profile_verified` would remain `unknown` in any envelope. CRL
// signature verification and OCSP response validation additionally
// require CRL/OCSP-issuance fixtures that do not yet exist; those
// layers are recorded as unimplemented rather than approximated.
