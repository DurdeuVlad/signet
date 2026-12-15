//! Canonicalization behavior proofs for the bounded XML profile.
//! Synthetic fixtures only.

use signet::xml_c14n::canonicalize_target;

#[test]
fn attribute_sorting_is_canonical() {
    let doc = br#"<r xml:id="t" zeta="1" alpha="2"><c/></r>"#;
    let out = canonicalize_target(doc, Some("t"), false).unwrap();
    let text = String::from_utf8(out).unwrap();
    let alpha_pos = text.find("alpha").unwrap();
    let zeta_pos = text.find("zeta").unwrap();
    assert!(alpha_pos < zeta_pos, "attributes sorted by name");
}

#[test]
fn namespace_declarations_render_before_attributes() {
    let doc = br#"<r xmlns:b="urn:b" xmlns:a="urn:a" xml:id="t" x="1"/>"#;
    let out = canonicalize_target(doc, Some("t"), false).unwrap();
    let text = String::from_utf8(out).unwrap();
    let ns_a = text.find("xmlns:a").unwrap();
    let ns_b = text.find("xmlns:b").unwrap();
    let attr_x = text.find("x=\"1\"").unwrap();
    assert!(ns_a < ns_b, "namespace declarations sorted by prefix");
    assert!(ns_b < attr_x, "namespaces precede attributes");
}

#[test]
fn text_escaping_follows_c14n() {
    let doc = br#"<r xml:id="t">a &amp; b &lt; c</r>"#;
    let out = canonicalize_target(doc, Some("t"), false).unwrap();
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "<r xml:id=\"t\">a &amp; b &lt; c</r>"
    );
}

#[test]
fn empty_element_becomes_start_end_pair() {
    // C14N spec section 3: canonical form never uses the self-closing
    // syntax — both input spellings render as start-end tag pairs.
    for input in [
        br#"<r xml:id="t"><empty></empty></r>"#.as_slice(),
        br#"<r xml:id="t"><empty/></r>"#.as_slice(),
    ] {
        let out = canonicalize_target(input, Some("t"), false).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.contains("<empty></empty>"),
            "empty elements canonicalize to start-end pairs: {text}"
        );
        assert!(!text.contains("<empty/>"), "no self-closing form: {text}");
    }
}

#[test]
fn ancestor_namespace_context_is_inclusive() {
    // inclusive C14N: the target subtree inherits the namespace
    // declared on its ancestor, rendered on the subtree root
    let doc = br#"<outer xmlns:p="urn:p"><p:inner xml:id="t">v</p:inner></outer>"#;
    let out = canonicalize_target(doc, Some("t"), false).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("xmlns:p=\"urn:p\""),
        "ancestor namespace rendered on subtree root: {text}"
    );
}

#[test]
fn comments_are_excluded() {
    let doc = br#"<r xml:id="t"><!-- hidden --><c>v</c></r>"#;
    let out = canonicalize_target(doc, Some("t"), false).unwrap();
    assert!(!String::from_utf8(out).unwrap().contains("hidden"));
}

#[test]
fn enveloped_transform_excludes_signature_subtree() {
    let doc = br#"<r xml:id="t"><a>1</a><Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo>x</SignedInfo></Signature><b>2</b></r>"#;
    let out = canonicalize_target(doc, Some("t"), true).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(!text.contains("SignedInfo"), "signature subtree excluded");
    assert!(text.contains("<a>1</a>"), "preceding sibling kept");
    assert!(text.contains("<b>2</b>"), "following sibling kept");
    assert!(text.ends_with("</r>"), "target end tag emitted");
}

#[test]
fn missing_target_produces_empty_output() {
    let doc = br#"<r xml:id="t">v</r>"#;
    let out = canonicalize_target(doc, Some("absent"), false).unwrap();
    assert!(
        out.is_empty(),
        "no emission window opens without the target"
    );
}

#[test]
fn whole_document_canonicalizes_without_target() {
    let doc = br#"<r><c>v</c></r>"#;
    let out = canonicalize_target(doc, None, false).unwrap();
    assert_eq!(String::from_utf8(out).unwrap(), "<r><c>v</c></r>");
}
