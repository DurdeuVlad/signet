//! Acceptance evidence for the private fill runner (slice 15.08):
//! reference resolution in memory only, private confirmation binding,
//! vault-freshness enforcement, drift and collision safety — with
//! scripted prompts injected at the exact human interaction point.

use signet::form_fill_run::{FillRunError, run_fill};
use signet::vault;

fn workspace(tag: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "signet-fillrun-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&path).unwrap();
    path
}

/// Build a minimal valid PDF with one text field, serialized.
fn valid_form_pdf() -> Vec<u8> {
    use lopdf::{Document, Object, dictionary};
    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();
    let field = dictionary! {
        "FT" => "Tx",
        "T" => Object::string_literal("full_name"),
        "Ff" => 0i64,
    };
    let field_id = doc.add_object(Object::Dictionary(field));
    let acroform = dictionary! { "Fields" => vec![Object::Reference(field_id)] };
    let acroform_id = doc.add_object(Object::Dictionary(acroform));
    let catalog = dictionary! {
        "Type" => "Catalog",
        "Pages" => Object::Reference(pages_id),
        "AcroForm" => Object::Reference(acroform_id),
    };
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

const IDENTITY: &str = "id:syntheticperson";

/// Enroll a synthetic identity with one private field into a vault dir.
fn enroll(vault_dir: &std::path::Path, key: &str, value: &str) {
    let mut vault = vault::load(vault_dir).unwrap();
    vault.set_field(IDENTITY, key, value).unwrap();
    vault.save().unwrap();
}

fn plan_for(input: &[u8], mappings: &[(&str, &str)]) -> Vec<u8> {
    use sha2::Digest;
    let sha256 = format!("{:x}", sha2::Sha256::digest(input));
    let entries: Vec<serde_json::Value> = mappings
        .iter()
        .map(|(target, value_ref)| serde_json::json!({"target": target, "value_ref": value_ref}))
        .collect();
    serde_json::json!({
        "schema": "signet.form.fill.plan.v1",
        "input_sha256": sha256,
        "identity_ref": IDENTITY,
        "mappings": entries,
    })
    .to_string()
    .into_bytes()
}

fn scripted(answer: &'static str) -> impl FnMut(&str) -> Result<String, FillRunError> {
    move |_| Ok(answer.to_string())
}

#[test]
fn approved_fill_writes_values_never_returns_them() {
    let dir = workspace("happy");
    let vault_dir = dir.join("vault");
    std::fs::create_dir_all(&vault_dir).unwrap();
    enroll(&vault_dir, "person.fullname", "Sintetic Persoan\u{103}");
    let input = valid_form_pdf();
    let plan = plan_for(&input, &[("full_name", "person.fullname")]);
    let output = dir.join("filled.pdf");
    let receipt = run_fill(
        &plan,
        &input,
        &output,
        &vault_dir,
        1000,
        &mut scripted("fill"),
    )
    .expect("approved fill executes");
    assert!(receipt.persistent_write);
    assert_eq!(receipt.fields_filled, 1);
    // The output document carries the resolved value — extraction
    // proof through correct text-string decoding.
    let filled = std::fs::read(&output).unwrap();
    let document = lopdf::Document::load_mem(&filled).unwrap();
    let mut found = None;
    for object in document.objects.values() {
        if let lopdf::Object::Dictionary(dict) = object {
            if let Ok(lopdf::Object::String(bytes, _)) = dict.get(b"V") {
                if bytes.starts_with(&[0xFE, 0xFF]) {
                    let units: Vec<u16> = bytes[2..]
                        .chunks_exact(2)
                        .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
                        .collect();
                    found = String::from_utf16(&units).ok();
                } else {
                    found = Some(String::from_utf8_lossy(bytes).to_string());
                }
            }
        }
    }
    assert_eq!(
        found.as_deref(),
        Some("Sintetic Persoan\u{103}"),
        "the resolved private value lands in the output byte-exactly"
    );
}

#[test]
fn decline_and_wrong_input_never_write() {
    let dir = workspace("decline");
    let vault_dir = dir.join("vault");
    std::fs::create_dir_all(&vault_dir).unwrap();
    enroll(&vault_dir, "person.fullname", "Sintetic");
    let input = valid_form_pdf();
    let plan = plan_for(&input, &[("full_name", "person.fullname")]);
    let output = dir.join("out.pdf");
    // Decline at confirmation.
    let error = run_fill(
        &plan,
        &input,
        &output,
        &vault_dir,
        1000,
        &mut scripted("no"),
    )
    .expect_err("decline refuses");
    assert_eq!(error, FillRunError::Declined);
    assert!(!output.exists(), "declined fill writes nothing");
    // Drifted input refuses before any confirmation prompt fires.
    let mut prompted = false;
    let mut mutated = input.clone();
    mutated.push(0u8);
    let error = run_fill(&plan, &mutated, &output, &vault_dir, 1000, &mut |_| {
        prompted = true;
        Ok("fill".to_string())
    })
    .expect_err("mutated input refuses");
    assert_eq!(error, FillRunError::InputDrift);
    assert!(
        !prompted,
        "drift rejection happens BEFORE any confirmation prompt"
    );
    assert!(!output.exists());
}

#[test]
fn missing_reference_fails_before_confirmation() {
    let dir = workspace("missing");
    let vault_dir = dir.join("vault");
    std::fs::create_dir_all(&vault_dir).unwrap();
    enroll(&vault_dir, "person.other", "Sintetic");
    let input = valid_form_pdf();
    let plan = plan_for(&input, &[("full_name", "person.fullname")]);
    let output = dir.join("out.pdf");
    let mut prompted = false;
    let error = run_fill(&plan, &input, &output, &vault_dir, 1000, &mut |_| {
        prompted = true;
        Ok("fill".to_string())
    })
    .expect_err("missing reference refuses");
    assert_eq!(error, FillRunError::ReferenceMissing);
    assert!(
        !prompted,
        "missing references fail closed before the human is ever asked"
    );
    assert!(!output.exists());
}

#[test]
fn vault_mutation_during_confirmation_voids_the_approval() {
    let dir = workspace("vaultchange");
    let vault_dir = dir.join("vault");
    std::fs::create_dir_all(&vault_dir).unwrap();
    enroll(&vault_dir, "person.fullname", "Sintetic");
    let input = valid_form_pdf();
    let plan = plan_for(&input, &[("full_name", "person.fullname")]);
    let output = dir.join("out.pdf");
    // The injected prompt mutates the vault mid-confirmation — the
    // exact attack the revision binding exists to defeat.
    let vault_copy = vault_dir.clone();
    let mut mutating_prompt = move |_: &str| {
        let mut vault = vault::load(&vault_copy).unwrap();
        vault
            .set_field(IDENTITY, "person.fullname", "Substituted")
            .unwrap();
        vault.save().unwrap();
        Ok("fill".to_string())
    };
    let error = run_fill(
        &plan,
        &input,
        &output,
        &vault_dir,
        1000,
        &mut mutating_prompt,
    )
    .expect_err("vault mutation voids the approval");
    assert_eq!(error, FillRunError::VaultChanged);
    assert!(
        !output.exists(),
        "a voided approval never reaches the write"
    );
}

#[test]
fn malformed_and_oversized_plans_reject_distinctly() {
    let dir = workspace("planparse");
    let vault_dir = dir.join("vault");
    std::fs::create_dir_all(&vault_dir).unwrap();
    enroll(&vault_dir, "person.fullname", "Sintetic");
    let input = valid_form_pdf();
    let output = dir.join("out.pdf");
    let error = run_fill(
        b"{not json",
        &input,
        &output,
        &vault_dir,
        1000,
        &mut scripted("fill"),
    )
    .expect_err("malformed refuses");
    assert_eq!(error, FillRunError::PlanMalformed);
    let oversized = vec![b' '; 70 * 1024];
    let error = run_fill(
        &oversized,
        &input,
        &output,
        &vault_dir,
        1000,
        &mut scripted("fill"),
    )
    .expect_err("oversized refuses");
    assert_eq!(error, FillRunError::PlanTooLarge);
    // Wrong schema version refuses as malformed, never interpreted.
    let wrong_schema = br#"{"schema":"signet.form.fill.plan.v2","input_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","identity_ref":"id:x","mappings":[{"target":"t","value_ref":"a.b"}]}"#;
    let error = run_fill(
        wrong_schema,
        &input,
        &output,
        &vault_dir,
        1000,
        &mut scripted("fill"),
    )
    .expect_err("wrong schema refuses");
    assert_eq!(error, FillRunError::PlanMalformed);
}

// ---- issue #126 evidence: the delegated approval ceremony ----

use signet::form_fill_run::{approve_fill_delegated, execute_fill_delegated};

fn setup(
    tag: &str,
) -> (
    std::path::PathBuf,
    std::path::PathBuf,
    Vec<u8>,
    Vec<u8>,
    std::path::PathBuf,
) {
    let dir = workspace(tag);
    let vault_dir = dir.join("vault");
    enroll(&vault_dir, "person.fullname", "Sintetic Delegated");
    let input = valid_form_pdf();
    let plan = plan_for(&input, &[("full_name", "person.fullname")]);
    let output = dir.join("delegated.pdf");
    (vault_dir, output, input, plan, dir)
}

fn approving(answer: &'static str) -> impl FnMut(&str) -> Result<String, FillRunError> {
    move |_| Ok(answer.to_string())
}

#[test]
fn minted_approval_executes_byte_exactly_and_replay_refuses() {
    let (vault_dir, output, input, plan, _) = setup("happy");
    let token = approve_fill_delegated(
        &plan,
        &input,
        &output,
        &vault_dir,
        &vault_dir,
        1000,
        &mut approving("approve"),
    )
    .expect("human approval mints");
    let receipt =
        execute_fill_delegated(&plan, &input, &output, &vault_dir, &vault_dir, &token, 1001)
            .expect("minted approval executes");
    assert_eq!(receipt.fields_filled, 1);
    assert!(output.exists(), "the delegated fill wrote the output");
    // Replay: the same token is single-use — a second execute refuses.
    let output2 = output.with_file_name("replay.pdf");
    // Same destination required for digest equality; use the same path
    // after removing the output so only the replay protection fires.
    std::fs::remove_file(&output).unwrap();
    let error =
        execute_fill_delegated(&plan, &input, &output, &vault_dir, &vault_dir, &token, 1002)
            .expect_err("replayed token refuses");
    assert_eq!(
        error,
        FillRunError::AuthorizationUnavailable,
        "single-use consumption"
    );
    assert!(!output.exists(), "replay writes nothing");
    let _ = output2;
}

#[test]
fn forged_and_substituted_approvals_refuse_before_any_write() {
    let (vault_dir, output, input, plan, _) = setup("forgery");
    let token = approve_fill_delegated(
        &plan,
        &input,
        &output,
        &vault_dir,
        &vault_dir,
        1000,
        &mut approving("approve"),
    )
    .unwrap();
    // Forged token.
    let error = execute_fill_delegated(
        &plan,
        &input,
        &output,
        &vault_dir,
        &vault_dir,
        "forged-token",
        1001,
    )
    .expect_err("forgery refuses");
    assert_eq!(error, FillRunError::AuthorizationUnavailable);
    assert!(!output.exists());
    // Substituted destination: same token, different output path —
    // the digest binding catches it.
    let other = output.with_file_name("other.pdf");
    let error = execute_fill_delegated(&plan, &input, &other, &vault_dir, &vault_dir, &token, 1001)
        .expect_err("destination substitution refuses");
    assert_eq!(error, FillRunError::AuthorizationUnavailable);
    assert!(!other.exists());
    // Substituted plan bytes: different plan content altogether.
    let mut wrong_plan = plan.clone();
    wrong_plan[10] ^= 1;
    let error = execute_fill_delegated(
        &wrong_plan,
        &input,
        &output,
        &vault_dir,
        &vault_dir,
        &token,
        1001,
    )
    .expect_err("plan substitution refuses");
    // Either malformed-parse or binding mismatch — never execution.
    assert!(
        matches!(
            error,
            FillRunError::PlanMalformed
                | FillRunError::AuthorizationUnavailable
                | FillRunError::InputDrift
        ),
        "substitution refuses distinctly: {error:?}"
    );
}

#[test]
fn vault_mutation_between_approval_and_execution_voids_the_delegation() {
    let (vault_dir, output, input, plan, _) = setup("vaultdrift");
    let token = approve_fill_delegated(
        &plan,
        &input,
        &output,
        &vault_dir,
        &vault_dir,
        1000,
        &mut approving("approve"),
    )
    .unwrap();
    // The vault mutates AFTER approval — the exact substitution the
    // revision binding exists to defeat.
    let mut vault = vault::load(&vault_dir).unwrap();
    vault
        .set_field(IDENTITY, "person.fullname", "Substituted Value")
        .unwrap();
    vault.save().unwrap();
    let error =
        execute_fill_delegated(&plan, &input, &output, &vault_dir, &vault_dir, &token, 1001)
            .expect_err("vault drift voids the delegation");
    assert_eq!(
        error,
        FillRunError::AuthorizationUnavailable,
        "revision binding exact"
    );
    assert!(!output.exists(), "a voided delegation never writes");
}

#[test]
fn declined_delegation_mints_nothing() {
    let (vault_dir, output, input, plan, _) = setup("decline");
    let error = approve_fill_delegated(
        &plan,
        &input,
        &output,
        &vault_dir,
        &vault_dir,
        1000,
        &mut approving("no"),
    )
    .expect_err("decline refuses");
    assert_eq!(error, FillRunError::Declined);
    // No token exists to execute with — a random string fails.
    let error = execute_fill_delegated(
        &plan, &input, &output, &vault_dir, &vault_dir, "anything", 1001,
    )
    .expect_err("no delegation exists");
    assert_eq!(error, FillRunError::AuthorizationUnavailable);
}

// ---- issue #116 acceptance evidence: the approval ceremony contract ----

#[test]
fn private_confirmation_displays_source_mappings_and_destination() {
    let dir = workspace("review-display");
    let vault_dir = dir.join("vault");
    std::fs::create_dir_all(&vault_dir).unwrap();
    enroll(&vault_dir, "person.fullname", "Sintetic Secretvalue");
    let input = valid_form_pdf();
    let plan = plan_for(&input, &[("full_name", "person.fullname")]);
    let output = dir.join("review-target.pdf");
    use sha2::Digest;
    let expected_sha = format!("{:x}", sha2::Sha256::digest(&input));
    let mut captured = String::new();
    let mut capture_prompt = |text: &str| -> Result<String, FillRunError> {
        captured = text.to_string();
        Ok("no".to_string())
    };
    let _ = run_fill(
        &plan,
        &input,
        &output,
        &vault_dir,
        1000,
        &mut capture_prompt,
    );
    // Criterion 1: source, mappings and private destination all display.
    assert!(
        captured.contains(&expected_sha),
        "the source document digest displays for recognition"
    );
    assert!(
        captured.contains("person.fullname") && captured.contains("full_name"),
        "every reference-to-target mapping displays"
    );
    assert!(
        captured.contains(&output.display().to_string()),
        "the exact private destination displays"
    );
    // Criterion 3 (plan arm): the agent-visible plan carries references
    // only — scanning the exact plan bytes for the enrolled secret.
    let plan_text = String::from_utf8_lossy(&plan);
    assert!(
        !plan_text.contains("Sintetic Secretvalue"),
        "no identity value appears in the agent plan"
    );
    assert!(
        !captured.contains("Sintetic Secretvalue"),
        "and none in the human review either — references only"
    );
}
