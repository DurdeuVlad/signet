//! Acceptance evidence for XML signature-target inspection (slice
//! 05.02, cases X02/X04): unique target identification, duplicate-ID
//! rejection, unsafe-directive rejection, external-reference rejection,
//! bounded failure — all without network or token access.

#![cfg(windows)]

use signet::xml_inspect::{MAX_XML_DEPTH, inspect_target};

const DOC: &str = r##"<?xml version="1.0"?>
<Invoice xmlns="urn:example">
  <Body Id="payload-1"><Value>100</Value></Body>
  <Signature xmlns="http://www.w3.org/2000/09/xmldsig#">
    <SignedInfo>
      <Reference URI="#payload-1"><DigestValue>AAAA</DigestValue></Reference>
    </SignedInfo>
  </Signature>
</Invoice>"##;

/// Unique target identification with the reference set reported.
#[test]
fn unique_target_and_reference_set_identified() {
    let report = inspect_target(DOC.as_bytes(), "payload-1").expect("inspects");
    assert_eq!(report.target_expanded_name, "Body");
    assert_eq!(report.root_name, "Invoice");
    assert_eq!(report.id_attribute, "Id");
    assert_eq!(report.reference_targets, vec!["payload-1".to_string()]);
    assert_eq!(report.signature_validity, "not-checked-inspection-only");
    assert!(report.element_count >= 4);
}

/// X02: duplicate IDs fail closed — the target is never a trusted
/// lookup when the same value labels two elements, even across
/// different attribute spellings.
#[test]
fn duplicate_ids_fail_closed() {
    let dup_same_spelling = r#"<R><A id="x"/><B id="x"/></R>"#;
    assert_eq!(
        inspect_target(dup_same_spelling.as_bytes(), "x")
            .err()
            .map(|e| e.reason()),
        Some("xml-duplicate-ids")
    );
    let dup_cross_spelling = r#"<R><A id="x"/><B Id="x"/></R>"#;
    assert_eq!(
        inspect_target(dup_cross_spelling.as_bytes(), "x")
            .err()
            .map(|e| e.reason()),
        Some("xml-duplicate-ids"),
        "uniqueness is verified across all ID-bearing spellings at once"
    );
    // A document with unique ids but a missing target reports absence.
    let unique = r#"<R><A id="present"/></R>"#;
    assert_eq!(
        inspect_target(unique.as_bytes(), "missing")
            .err()
            .map(|e| e.reason()),
        Some("xml-target-not-found")
    );
}

/// X04: DTD/entity declarations never parse — rejected before the
/// parser runs, including the billion-laughs shape.
#[test]
fn unsafe_directives_rejected() {
    let laughs = r#"<?xml version="1.0"?>
<!DOCTYPE lolz [<!ENTITY lol "laugh"><!ENTITY lol2 "&lol;&lol;&lol;">]>
<Root Id="t">&lol2;</Root>"#;
    assert_eq!(
        inspect_target(laughs.as_bytes(), "t")
            .err()
            .map(|e| e.reason()),
        Some("xml-unsafe-directives"),
        "entity-expansion surface eliminated before parsing"
    );
    let external_entity = r#"<!DOCTYPE r [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><r Id="t"/>"#;
    assert_eq!(
        inspect_target(external_entity.as_bytes(), "t")
            .err()
            .map(|e| e.reason()),
        Some("xml-unsafe-directives")
    );
}

/// X04: external reference URIs reject rather than fetching anything.
#[test]
fn external_references_rejected() {
    let doc = r#"<R><S xmlns="http://www.w3.org/2000/09/xmldsig#">
      <Reference URI="https://attacker.example/evil.xml"/></S><T Id="t"/></R>"#;
    assert_eq!(
        inspect_target(doc.as_bytes(), "t")
            .err()
            .map(|e| e.reason()),
        Some("xml-external-reference")
    );
    // Even a protocol-relative or bare-path reference is external.
    let path_ref = r#"<R><S><Reference URI="/local/other.xml"/></S><T Id="t"/></R>"#;
    assert_eq!(
        inspect_target(path_ref.as_bytes(), "t")
            .err()
            .map(|e| e.reason()),
        Some("xml-external-reference")
    );
}

/// X04: depth and size budgets bind parsing — excessive nesting fails
/// without unbounded CPU or memory.
#[test]
fn bounds_enforced() {
    let depth = MAX_XML_DEPTH + 8;
    let mut deep = String::new();
    for level in 0..depth {
        deep.push_str(&format!("<N{level}>"));
    }
    deep.push_str(r#"<T Id="t"/>"#);
    for level in (0..depth).rev() {
        deep.push_str(&format!("</N{level}>"));
    }
    assert_eq!(
        inspect_target(deep.as_bytes(), "t")
            .err()
            .map(|e| e.reason()),
        Some("xml-bounds-exceeded")
    );
    assert_eq!(
        inspect_target(&[], "t").err().map(|e| e.reason()),
        Some("xml-empty-or-oversized")
    );
    assert_eq!(
        inspect_target(b"not xml at all", "t")
            .err()
            .map(|e| e.reason()),
        Some("xml-malformed")
    );
    // Structural side-effect proof: the module cannot reach network or
    // token — no such constructs exist in its source.
    let source =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/xml_inspect.rs"))
            .unwrap();
    for banned in ["TcpStream", "reqwest", "WinHttp", "ncrypt", "http::"] {
        assert!(
            !source.contains(banned),
            "module must not reference {banned}"
        );
    }
}
