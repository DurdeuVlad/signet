// Anti-drift gate for the cms-p7 skill (slice 04.08).

/// Documented operations exist in the real sources on this tree.
#[test]
fn documented_operations_exist() {
    let base = concat!(env!("CARGO_MANIFEST_DIR"), "/src");
    let inspect = std::fs::read_to_string(format!("{base}/cms_inspect.rs")).unwrap();
    let verify = std::fs::read_to_string(format!("{base}/cms_verify.rs")).unwrap();
    let sign = std::fs::read_to_string(format!("{base}/cms_sign.rs")).unwrap();
    assert!(inspect.contains("pub fn inspect"), "inspection exists");
    assert!(
        verify.contains("pub fn verify_detached"),
        "detached verification exists"
    );
    assert!(
        sign.contains("pub fn sign_detached"),
        "detached creation exists"
    );
    // Encapsulated creation is lane-pending: if present it must be real,
    // if absent the skill must mark it in-flight (checked in the honesty test).
}

/// Merge-pending honesty: extraction is either present in the tree or
/// documented as in-flight — never asserted as present fact when absent.
#[test]
fn extraction_honesty_holds() {
    let base = concat!(env!("CARGO_MANIFEST_DIR"), "/src");
    let doc = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/skills/cms-p7/SKILL.md"
    ))
    .unwrap();
    let extract_present = std::path::Path::new(&format!("{base}/cms_extract.rs")).exists();
    if extract_present {
        assert!(
            doc.contains("cms_extract"),
            "present extraction may be documented"
        );
    } else {
        assert!(
            doc.contains("merge") || doc.contains("in flight") || doc.contains("in-flight"),
            "absent extraction must be documented as pending, not fact"
        );
        assert!(
            !doc.contains("`cms_extract::extract`"),
            "never names a phantom operation"
        );
    }
    let sign_src = std::fs::read_to_string(format!("{base}/cms_sign.rs")).unwrap();
    if !sign_src.contains("sign_encapsulated") {
        assert!(
            doc.contains("in flight"),
            "absent encapsulated creation documented as pending"
        );
        assert!(
            !doc.contains("`cms_sign::SyntheticSigner::sign_encapsulated`"),
            "never names phantom encapsulated op"
        );
    }
}

/// The platform limitation and trust boundaries are explicit.
#[test]
fn boundaries_are_explicit() {
    let doc = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/skills/cms-p7/SKILL.md"
    ))
    .unwrap();
    assert!(
        doc.contains("CMSG_CTRL_ADD_SIGNER"),
        "exact platform finding"
    );
    assert!(doc.contains("never legal authority"), "authority boundary");
    assert!(doc.contains("per signer"), "per-signer divergence honesty");
}
