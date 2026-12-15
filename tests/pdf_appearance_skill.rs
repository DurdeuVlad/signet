// Anti-drift gate for the pdf-appearance skill (slice 02.07): the
// documented surface must match the real modules — the skill may never
// describe operations that do not exist.

/// Every operation the skill names exists in the real module sources.
#[test]
fn documented_operations_exist_in_source() {
    let base = concat!(env!("CARGO_MANIFEST_DIR"), "/src");
    let appearance = std::fs::read_to_string(format!("{base}/pdf_appearance.rs")).unwrap();
    let font = std::fs::read_to_string(format!("{base}/pdf_font.rs")).unwrap();
    let render = std::fs::read_to_string(format!("{base}/pdf_render.rs")).unwrap();
    let signvis = std::fs::read_to_string(format!("{base}/pdf_signvisible.rs")).unwrap();
    assert!(
        appearance.contains("pub fn validate"),
        "placement validation exists"
    );
    assert!(appearance.contains("pub fn compose"), "composition exists");
    assert!(font.contains("EmbeddedFont"), "font embedding exists");
    assert!(
        render.contains("pub fn render_page_png"),
        "rendering exists"
    );
    assert!(
        signvis.contains("pub fn prepare_visible_revision"),
        "revision preparation exists"
    );
}

/// The skill keeps the paint-is-never-proof boundary explicit and
/// documents the live-token honesty gate.
#[test]
fn skill_holds_the_boundaries() {
    let doc = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/skills/pdf-appearance/SKILL.md"
    ))
    .unwrap();
    assert!(
        doc.contains("never cryptographic"),
        "paint-never-proof boundary explicit"
    );
    assert!(
        doc.contains("hardware-gated"),
        "live-token honesty explicit"
    );
    assert!(
        doc.contains("never evidence of signature validity"),
        "verification-boundary explicit"
    );
}
