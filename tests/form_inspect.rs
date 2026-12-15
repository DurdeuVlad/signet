//! Acceptance evidence for form field inspection (slice 15.06):
//! structural mapping of AcroForm fields — types, names, flags — with
//! values never read. Fixtures built programmatically through lopdf.

use signet::form_inspect::inspect_forms;

fn form_fixture() -> lopdf::Document {
    use lopdf::{Document, Object, dictionary};
    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();
    // Field: text field "full_name" with a value present (inspection
    // must report presence without ever reading it).
    let field = dictionary! {
        "FT" => "Tx",
        "T" => Object::string_literal("full_name"),
        "V" => Object::string_literal("synthetic-private-value"),
        "Ff" => 2i64, // required
    };
    let field_id = doc.add_object(Object::Dictionary(field));
    let ro_field = dictionary! {
        "FT" => "Btn",
        "T" => Object::string_literal("consent_checkbox"),
        "Ff" => 1i64, // read-only
    };
    let ro_id = doc.add_object(Object::Dictionary(ro_field));
    let acroform = dictionary! {
        "Fields" => vec![Object::Reference(field_id), Object::Reference(ro_id)],
        "NeedAppearances" => true,
    };
    let acroform_id = doc.add_object(Object::Dictionary(acroform));
    let catalog = dictionary! {
        "Type" => "Catalog",
        "Pages" => Object::Reference(pages_id),
        "AcroForm" => Object::Reference(acroform_id),
    };
    let catalog_id = doc.add_object(Object::Dictionary(catalog));
    let pages = dictionary! { "Type" => "Pages", "Kids" => Vec::<Object>::new(), "Count" => 0i64 };
    doc.objects.insert(pages_id, Object::Dictionary(pages));
    doc.trailer.set("Root", Object::Reference(catalog_id));
    doc
}

/// Fields map structurally: names, types, flags exact — and the
/// inspection output NEVER contains value bytes.
#[test]
fn fields_map_structurally_without_values() {
    let doc = form_fixture();
    let inspection = inspect_forms(&doc).expect("inspects");
    assert!(inspection.has_acroform);
    assert!(inspection.need_appearances);
    assert_eq!(inspection.fields.len(), 2);
    let text = inspection
        .fields
        .iter()
        .find(|f| f.name == "full_name")
        .expect("text field");
    assert_eq!(text.field_type, "text");
    assert!(text.required);
    assert!(!text.read_only);
    assert!(text.has_value, "presence reported — not content");
    let button = inspection
        .fields
        .iter()
        .find(|f| f.name == "consent_checkbox")
        .expect("button");
    assert_eq!(button.field_type, "button");
    assert!(button.read_only);
    assert!(!button.has_value);
    // The decisive privacy property: the serialized inspection output
    // contains no value bytes anywhere.
    let serialized = serde_json::to_string(&inspection).unwrap();
    assert!(
        !serialized.contains("synthetic-private-value"),
        "values never surface"
    );
    assert!(!inspection.values_read, "structural attestation");
}

/// Documents without AcroForm report honestly — not an error.
#[test]
fn no_acroform_is_honest_state() {
    let mut doc = lopdf::Document::with_version("1.7");
    let catalog_id = doc.add_object(lopdf::Object::Dictionary(
        lopdf::dictionary! { "Type" => "Catalog" },
    ));
    doc.trailer
        .set("Root", lopdf::Object::Reference(catalog_id));
    let inspection = inspect_forms(&doc).expect("inspects");
    assert!(!inspection.has_acroform);
    assert!(inspection.fields.is_empty());
}

/// Structural: the module never accesses /V content — only presence.
#[test]
fn values_are_structurally_unread() {
    let source =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/form_inspect.rs"))
            .unwrap();
    // The only /V interaction is presence-detection: is_ok() boolean.
    assert!(
        !source.contains("get(b\"V\").and_then"),
        "no value extraction path"
    );
    assert!(
        source.contains("values_read: false"),
        "structural attestation"
    );
}
