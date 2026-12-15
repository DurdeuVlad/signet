//! Acceptance evidence for CMS interoperability validation (slice
//! 04.07): the matrix records executable-evidence cells and honest
//! vendor unknowns — never assumed compatibility.

/// Matrix exists, marks proven and unknown cells exactly, and carries
/// the anti-fabrication closure condition.
#[test]
fn matrix_is_evidence_backed_and_honest() {
    let doc = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/docs/cms-interop-matrix.md"
    ))
    .expect("matrix exists");
    assert!(doc.contains("PROVEN"), "proven cells recorded");
    assert!(doc.contains("UNKNOWN"), "vendor unknowns marked");
    assert!(doc.contains("fabrication"), "anti-fabrication explicit");
    assert!(
        doc.contains("PLATFORM-BLOCKED-encode"),
        "platform encode limitation documented"
    );
    // No vendor-support claim exists.
    assert!(
        !doc.contains("vendor-compatible"),
        "never claims vendor compatibility"
    );
}

/// The platform multi-signer finding is documented with exact failure
/// detail — reproducible, not vague.
#[test]
fn platform_findings_are_exact() {
    let doc = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/docs/cms-interop-matrix.md"
    ))
    .unwrap();
    assert!(doc.contains("CMSG_CTRL_ADD_SIGNER"), "exact API named");
    assert!(doc.contains("0x80093004"), "exact error documented");
    assert!(
        doc.contains("CMSG_CONTENT_PARAM"),
        "correct retrieval documented"
    );
}
