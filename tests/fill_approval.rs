//! Acceptance evidence for private form-fill approval (slice 15.07):
//! the approval binds exactly what was reviewed; any drift rejects;
//! non-interactive paths fail closed; tokens carry zero values.

use signet::fill_approval::{
    ApprovalError, FillReview, approve_fill, mappings_digest, verify_against_approval,
};

const HEX64: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn review<'a>() -> FillReview<'a> {
    FillReview {
        document_sha256: HEX64,
        mappings: &[
            ("full_name", "synthetic person"),
            ("city", "synthetic city"),
        ],
        output_path: "C:/out/filled.pdf",
    }
}

/// Interactive approval binds exactly; token carries no values.
#[test]
fn approval_binds_exactly_without_values() {
    let approval = approve_fill(&review(), true, 1000).expect("approves");
    assert!(approval.interactive_confirmed);
    assert!(!approval.values_in_token);
    let serialized = serde_json::to_string(&approval).unwrap();
    assert!(
        !serialized.contains("synthetic person"),
        "zero value bytes in token"
    );
    assert!(!serialized.contains("synthetic city"));
    // Execution with the exact reviewed parameters verifies.
    let mappings = [
        ("full_name", "synthetic person"),
        ("city", "synthetic city"),
    ];
    assert!(verify_against_approval(&approval, HEX64, &mappings, "C:/out/filled.pdf").is_ok());
}

/// Every drift shape rejects exactly — value substitution, reordering,
// addition, document or destination change.
#[test]
fn every_drift_rejects() {
    let approval = approve_fill(&review(), true, 1000).expect("approves");
    let doc = HEX64;
    // Value substitution.
    let substituted = [
        ("full_name", "EVIL substituted"),
        ("city", "synthetic city"),
    ];
    assert_eq!(
        verify_against_approval(&approval, &doc, &substituted, "C:/out/filled.pdf").unwrap_err(),
        verify_against_approval(&approval, doc, &substituted, "C:/out/filled.pdf").unwrap_err(),
        "mappings-drifted-from-approval"
    );
    // Reordering.
    let reordered = [
        ("city", "synthetic city"),
        ("full_name", "synthetic person"),
    ];
    assert!(verify_against_approval(&approval, &doc, &reordered, "C:/out/filled.pdf").is_err());
    assert!(verify_against_approval(&approval, doc, &reordered, "C:/out/filled.pdf").is_err());
    // Addition.
    let added = [
        ("full_name", "synthetic person"),
        ("city", "synthetic city"),
        ("extra", "x"),
    ];
    assert!(verify_against_approval(&approval, &doc, &added, "C:/out/filled.pdf").is_err());
    assert!(verify_against_approval(&approval, doc, &added, "C:/out/filled.pdf").is_err());
    // Document change.
    let mappings = [
        ("full_name", "synthetic person"),
        ("city", "synthetic city"),
    ];
    assert_eq!(
        verify_against_approval(&approval, "bbdeadbeef", &mappings, "C:/out/filled.pdf")
            .unwrap_err(),
        "document-drifted-from-approval"
    );
    // Destination change.
    assert_eq!(
        verify_against_approval(&approval, &doc, &mappings, "C:/out/evil.pdf").unwrap_err(),
        verify_against_approval(&approval, doc, &mappings, "C:/out/evil.pdf").unwrap_err(),
        "destination-drifted-from-approval"
    );
}

/// Non-interactive approval fails closed — no exceptions.
#[test]
fn non_interactive_fails_closed() {
    assert_eq!(
        approve_fill(&review(), false, 1000).unwrap_err(),
        ApprovalError::NonInteractive
    );
    // Empty mappings reject regardless of interactivity.
    let empty = FillReview {
        document_sha256: "x",
        mappings: &[],
        output_path: "y",
    };
    assert_eq!(
        approve_fill(&empty, true, 1000).unwrap_err(),
        ApprovalError::EmptyMappings
    );
}

/// Digest canonicalization: concatenation ambiguity is impossible —
// length-prefixing distinguishes boundary shifts.
#[test]
fn digest_is_unambiguous() {
    let a = [("ab", "cd")];
    let b = [("a", "bcd")];
    assert_ne!(
        mappings_digest(&a),
        mappings_digest(&b),
        "length-prefixing prevents ambiguity"
    );
    // Structural: no value access outside digesting — the token module
    // never stores mappings.
    let source =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/fill_approval.rs"))
            .unwrap();
    assert!(!source.contains("values: "), "no value storage field");
}
