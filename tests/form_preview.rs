#![cfg(windows)]

//! Library-level evidence for the form-preview mapping machinery:
//! validation strictness and eligibility evaluation without any CLI.

use signet::form_inspect::{FormField, FormInspection};
use signet::form_preview::{MappingError, parse_mapping, preview_fill};

fn inspection(fields: Vec<FormField>) -> FormInspection {
    FormInspection {
        has_acroform: true,
        fields,
        need_appearances: false,
        xfa_present: false,
        values_read: false,
    }
}

fn text_field(name: &str, read_only: bool) -> FormField {
    FormField {
        name: name.to_string(),
        field_type: "text".to_string(),
        has_value: false,
        read_only,
        required: false,
    }
}

fn button_field(name: &str) -> FormField {
    FormField {
        name: name.to_string(),
        field_type: "button".to_string(),
        has_value: false,
        read_only: false,
        required: false,
    }
}

fn valid() -> String {
    r#"{"schema":"signet.identity.mapping.v1","identity_ref":"id:a","fields":[{"target":"acroform:name","value_ref":"person.full_name"}]}"#.to_string()
}

#[test]
fn valid_mapping_parses_exactly() {
    let mapping = parse_mapping(&valid()).expect("valid mapping parses");
    assert_eq!(mapping.identity_ref, "id:a");
    assert_eq!(mapping.entries.len(), 1);
    assert_eq!(mapping.entries[0].0, "acroform:name");
    assert_eq!(mapping.entries[0].1, "person.full_name");
}

#[test]
fn every_smuggling_shape_rejects_distinctly() {
    let cases: Vec<(&str, MappingError)> = vec![
        (
            r#"{"schema":"signet.identity.mapping.v1","identity_ref":"id:a","fields":[{"target":"acroform:name","value_ref":"person.x","value":"lit"}]}"#,
            MappingError::LiteralValueRejected,
        ),
        (
            r#"{"schema":"signet.identity.mapping.v1","identity_ref":"id:a","fields":[{"target":"acroform:name","value_ref":"person.x","literal":"lit"}]}"#,
            MappingError::LiteralValueRejected,
        ),
        (
            r#"{"schema":"signet.identity.mapping.v1","identity_ref":"id:a","fields":[{"target":"acroform:name","value_ref":"person.x"},{"target":"acroform:name","value_ref":"person.y"}]}"#,
            MappingError::DuplicateTarget,
        ),
        (
            r#"{"schema":"wrong","identity_ref":"id:a","fields":[{"target":"acroform:name","value_ref":"person.x"}]}"#,
            MappingError::UnknownSchema,
        ),
        (
            r#"{"schema":"signet.identity.mapping.v1","identity_ref":"id:a","fields":[{"target":"acroform:name","value_ref":"person.x.y"}]}"#,
            MappingError::InvalidValueRef,
        ),
        (
            r#"{"schema":"signet.identity.mapping.v1","identity_ref":"id:a","fields":[{"target":"acroform:name","value_ref":"${person.x}"}]}"#,
            MappingError::InvalidValueRef,
        ),
        (
            r#"{"schema":"signet.identity.mapping.v1","identity_ref":"id:a","fields":[{"target":"acroform:name","value_ref":"person"}]}"#,
            MappingError::InvalidValueRef,
        ),
        (
            r#"{"schema":"signet.identity.mapping.v1","identity_ref":"id:a","fields":[{"target":"other:name","value_ref":"person.x"}]}"#,
            MappingError::InvalidTarget,
        ),
        (
            r#"{"schema":"signet.identity.mapping.v1","identity_ref":"id:a","fields":[{"target":"acroform:na=me","value_ref":"person.x"}]}"#,
            MappingError::InvalidTarget,
        ),
        (
            r#"{"schema":"signet.identity.mapping.v1","identity_ref":"bad","fields":[{"target":"acroform:name","value_ref":"person.x"}]}"#,
            MappingError::InvalidIdentityRef,
        ),
        (
            r#"{"schema":"signet.identity.mapping.v1","identity_ref":"id:a","fields":[]}"#,
            MappingError::EmptyMappings,
        ),
        (
            r#"{"schema":"signet.identity.mapping.v1","identity_ref":"id:a","fields":[{"target":"acroform:name","value_ref":"person.x"}],"extra":1}"#,
            MappingError::Malformed,
        ),
        ("not json", MappingError::Malformed),
    ];
    for (json, expected) in cases {
        assert_eq!(
            parse_mapping(json).err(),
            Some(expected),
            "exact rejection for {json}"
        );
    }
}

#[test]
fn eligibility_evaluation_is_exact_per_shape() {
    let form = inspection(vec![
        text_field("name", false),
        text_field("locked", true),
        button_field("check"),
    ]);
    let mapping = parse_mapping(
        r#"{"schema":"signet.identity.mapping.v1","identity_ref":"id:a","fields":[
            {"target":"acroform:name","value_ref":"person.a"},
            {"target":"acroform:absent","value_ref":"person.b"},
            {"target":"acroform:check","value_ref":"person.c"},
            {"target":"acroform:locked","value_ref":"person.d"}
        ]}"#,
    )
    .unwrap();
    let preview = preview_fill("f".repeat(64), &form, &mapping);
    let eligibility: Vec<&str> = preview.mappings.iter().map(|m| m.eligibility).collect();
    assert_eq!(
        eligibility,
        vec![
            "eligible",
            "target-missing",
            "target-unsupported-type",
            "target-read-only"
        ]
    );
    assert!(!preview.all_eligible);
    assert_eq!(preview.fit, "unknown");
    assert_eq!(preview.identity_existence, "unknown-until-private-execute");
    assert!(!preview.vault_unlocked);
    assert!(!preview.values_resolved);
    assert!(!preview.persistent_write);
}

#[test]
fn all_eligible_only_when_every_target_is_fillable_text() {
    let form = inspection(vec![text_field("name", false)]);
    let mapping = parse_mapping(&valid()).unwrap();
    let preview = preview_fill("f".repeat(64), &form, &mapping);
    assert!(preview.all_eligible);
}
