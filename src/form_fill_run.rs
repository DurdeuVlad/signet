//! Private form-fill execution runner (slice 15.08/15.09): consumes a
//! preview-published plan, resolves references against the vault in
//! memory only, passes the human through a private terminal
//! confirmation, binds the approval cryptographically and executes
//! against drift, ambiguity and collision rejection. Values never
//! appear in any return, log, plan or error — only their absence or
//! presence is ever reported.

use std::path::Path;

use crate::fill_approval::{FillReview, approve_fill, verify_against_approval};
use crate::form_fill::{FillError, execute_fill};
use crate::vault::{self, Vault};

const MAX_PLAN_BYTES: usize = 64 * 1024;
const PLAN_SCHEMA: &str = "signet.form.fill.plan.v1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FillRunError {
    /// Plan is not the exact canonical v1 shape — malformed input is
    /// never interpreted charitably.
    PlanMalformed,
    PlanTooLarge,
    /// Input bytes do not match the plan's bound digest — the document
    /// changed since review, so the review is void.
    InputDrift,
    /// A referenced value does not exist in the vault — missing fields
    /// fail closed before any confirmation or write.
    ReferenceMissing,
    /// The identity reference resolves to no enrolled identity.
    IdentityMissing,
    /// No trustworthy local confirmation path — never fill without one.
    AuthorizationUnavailable,
    /// The person declined at the private confirmation.
    Declined,
    /// The vault changed between resolution and execution — the exact
    /// snapshot the person approved no longer exists.
    VaultChanged,
    VaultUnavailable,
    Fill(FillError),
}

impl FillRunError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::PlanMalformed => "fill-plan-malformed",
            Self::PlanTooLarge => "fill-plan-too-large",
            Self::InputDrift => "fill-input-drifted-since-review",
            Self::ReferenceMissing => "fill-reference-missing-fails-closed",
            Self::IdentityMissing => "fill-identity-missing",
            Self::AuthorizationUnavailable => "authorization-unavailable",
            Self::Declined => "fill-declined-by-user",
            Self::VaultChanged => "fill-vault-changed-reapproval-required",
            Self::VaultUnavailable => "fill-vault-unavailable",
            Self::Fill(error) => error.reason(),
        }
    }
}

/// The opaque receipt: structural facts only. Never values, never
/// value lengths, never rendered content.
#[derive(Debug)]
pub struct FillReceipt {
    pub fields_filled: usize,
    pub persistent_write: bool,
}

pub(crate) struct PlanShape {
    input_sha256: String,
    identity_ref: String,
    mappings: Vec<(String, String)>,
}

/// Parse the plan as strictly untrusted data: exact schema, exact key
/// set, size cap — the same boundary discipline as the mapping parser.
pub(crate) fn parse_plan(text: &str) -> Result<PlanShape, FillRunError> {
    if text.len() > MAX_PLAN_BYTES {
        return Err(FillRunError::PlanTooLarge);
    }
    let document: serde_json::Value =
        serde_json::from_str(text).map_err(|_| FillRunError::PlanMalformed)?;
    let object = document.as_object().ok_or(FillRunError::PlanMalformed)?;
    if object.keys().any(|key| {
        key != "schema" && key != "input_sha256" && key != "identity_ref" && key != "mappings"
    }) {
        return Err(FillRunError::PlanMalformed);
    }
    if object.get("schema").and_then(|v| v.as_str()) != Some(PLAN_SCHEMA) {
        return Err(FillRunError::PlanMalformed);
    }
    let input_sha256 = object
        .get("input_sha256")
        .and_then(|v| v.as_str())
        .filter(|text| text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or(FillRunError::PlanMalformed)?
        .to_string();
    let identity_ref = object
        .get("identity_ref")
        .and_then(|v| v.as_str())
        .ok_or(FillRunError::PlanMalformed)?
        .to_string();
    let entries = object
        .get("mappings")
        .and_then(|v| v.as_array())
        .filter(|entries| !entries.is_empty())
        .ok_or(FillRunError::PlanMalformed)?;
    let mut mappings = Vec::new();
    for entry in entries {
        let pair = entry.as_object().ok_or(FillRunError::PlanMalformed)?;
        let target = pair
            .get("target")
            .and_then(|v| v.as_str())
            .ok_or(FillRunError::PlanMalformed)?
            .to_string();
        let value_ref = pair
            .get("value_ref")
            .and_then(|v| v.as_str())
            .ok_or(FillRunError::PlanMalformed)?
            .to_string();
        mappings.push((target, value_ref));
    }
    Ok(PlanShape {
        input_sha256,
        identity_ref,
        mappings,
    })
}

/// Execute the private fill. The prompt callback is the private local
/// confirmation path — production wires the TTY gate exactly as the
/// identity UI does; tests inject scripted answers. The callback never
/// receives values: the review displays references, targets and the
/// destination only.
pub fn run_fill<F>(
    plan_bytes: &[u8],
    input_bytes: &[u8],
    output_path: &Path,
    vault_directory: &Path,
    now_epoch: i64,
    prompt: &mut F,
) -> Result<FillReceipt, FillRunError>
where
    F: FnMut(&str) -> Result<String, FillRunError>,
{
    let plan_text = std::str::from_utf8(plan_bytes).map_err(|_| FillRunError::PlanMalformed)?;
    let plan = parse_plan(plan_text)?;
    // Drift gate before anything else: the reviewed document is the
    // only document this plan may fill.
    use sha2::Digest;
    let actual = format!("{:x}", sha2::Sha256::digest(input_bytes));
    if actual != plan.input_sha256 {
        return Err(FillRunError::InputDrift);
    }
    let vault = vault::load(vault_directory).map_err(|_| FillRunError::VaultUnavailable)?;
    if !vault.has_fields(&plan.identity_ref) {
        return Err(FillRunError::IdentityMissing);
    }
    let revision_at_resolution = vault.revision();
    // Resolve references in memory only. A missing reference fails
    // closed before confirmation — the person never approves a fill
    // that cannot complete.
    let mut resolved: Vec<(String, String)> = Vec::new();
    for (target, value_ref) in &plan.mappings {
        let Some(value) = vault.field_value(&plan.identity_ref, value_ref) else {
            return Err(FillRunError::ReferenceMissing);
        };
        resolved.push((target.clone(), value));
    }
    // Private confirmation: the review names the identity reference,
    // every reference-to-target pair and the destination — never a
    // resolved value. The exact confirmation phrase binds intent; a
    // bare yes is too easy to pipe.
    let mut review_text = String::from(
        "Signet private form fill review.\r\nDisplay names and field references only — values stay hidden.\r\n",
    );
    use std::fmt::Write;
    write!(
        review_text,
        "Source document SHA-256: {}\r\nIdentity: {}\r\nDestination: {}\r\nFields:\r\n",
        plan.input_sha256,
        plan.identity_ref,
        output_path.display()
    )
    .expect("writing to a string");
    for (target, value_ref) in &plan.mappings {
        write!(review_text, "  {value_ref} -> {target}\r\n").expect("writing to a string");
    }
    write!(
        review_text,
        "Type exactly 'fill' to write the filled document, anything else cancels: "
    )
    .expect("writing to a string");
    let answer = prompt(&review_text)?;
    if answer.trim() != "fill" {
        return Err(FillRunError::Declined);
    }
    // Vault freshness: a mutation since resolution voids the approval —
    // the person reviewed a snapshot that no longer exists.
    let reloaded = vault::load(vault_directory).map_err(|_| FillRunError::VaultUnavailable)?;
    if reloaded.revision() != revision_at_resolution {
        return Err(FillRunError::VaultChanged);
    }
    // The approval binds the exact resolved values, document digest
    // and destination — then execution verifies before touching bytes.
    let mapping_refs: Vec<(&str, &str)> = resolved
        .iter()
        .map(|(t, v)| (t.as_str(), v.as_str()))
        .collect();
    let output_string = output_path.display().to_string();
    let review = FillReview {
        document_sha256: &plan.input_sha256,
        mappings: &mapping_refs,
        output_path: &output_string,
    };
    let approval = approve_fill(&review, true, now_epoch)
        .map_err(|_| FillRunError::AuthorizationUnavailable)?;
    verify_against_approval(&approval, &plan.input_sha256, &mapping_refs, &output_string)
        .map_err(|_| FillRunError::AuthorizationUnavailable)?;
    execute_fill(
        input_bytes,
        &approval,
        &mapping_refs,
        &plan.input_sha256,
        output_path,
    )
    .map_err(FillRunError::Fill)?;
    Ok(FillReceipt {
        fields_filled: resolved.len(),
        persistent_write: true,
    })
}

/// The human side of delegated execution (issue #126): identical
/// review discipline as direct filling — references, targets and
/// destination displayed, never values — but instead of executing,
/// mint an approval token binding the exact operation: input digest,
/// canonical destination, vault revision and plan bytes. The MCP
/// execute path consumes this token; vault drift or any parameter
/// substitution voids it cryptographically.
pub fn approve_fill_delegated<F>(
    plan_bytes: &[u8],
    input_bytes: &[u8],
    output_path: &Path,
    vault_directory: &Path,
    registry_directory: &Path,
    now_epoch: i64,
    prompt: &mut F,
) -> Result<String, FillRunError>
where
    F: FnMut(&str) -> Result<String, FillRunError>,
{
    let plan_text = std::str::from_utf8(plan_bytes).map_err(|_| FillRunError::PlanMalformed)?;
    let plan = parse_plan(plan_text)?;
    use sha2::Digest;
    let actual = format!("{:x}", sha2::Sha256::digest(input_bytes));
    if actual != plan.input_sha256 {
        return Err(FillRunError::InputDrift);
    }
    let vault = vault::load(vault_directory).map_err(|_| FillRunError::VaultUnavailable)?;
    if !vault.has_fields(&plan.identity_ref) {
        return Err(FillRunError::IdentityMissing);
    }
    // Reference availability gates the approval: the human never
    // approves a fill that cannot complete. Values are not resolved
    // here — existence is checkable without exposure.
    for (_, value_ref) in &plan.mappings {
        if vault.field_value(&plan.identity_ref, value_ref).is_none() {
            return Err(FillRunError::ReferenceMissing);
        }
    }
    let revision = vault.revision();
    let mut review_text = String::from(
        "Signet delegated form fill approval.\r\nAn agent will execute this exact fill after you approve.\r\n",
    );
    use std::fmt::Write;
    write!(
        review_text,
        "Source document SHA-256: {}\r\nIdentity: {}\r\nDestination: {}\r\nFields:\r\n",
        plan.input_sha256,
        plan.identity_ref,
        output_path.display()
    )
    .expect("writing to a string");
    for (target, value_ref) in &plan.mappings {
        write!(review_text, "  {value_ref} -> {target}\r\n").expect("writing to a string");
    }
    write!(
        review_text,
        "Type exactly 'approve' to delegate this one execution, anything else cancels: "
    )
    .expect("writing to a string");
    let answer = prompt(&review_text)?;
    if answer.trim() != "approve" {
        return Err(FillRunError::Declined);
    }
    let Some(output_string) = crate::approvals::canonical_destination_string(output_path) else {
        return Err(FillRunError::Fill(FillError::Io));
    };
    let plan_digest = format!("{:x}", sha2::Sha256::digest(plan_bytes));
    let digest = crate::approvals::param_digest(
        "form-fill-execute",
        &[
            &plan.input_sha256,
            &output_string,
            &revision.to_string(),
            &plan_digest,
        ],
    );
    crate::approvals::mint(registry_directory, "form-fill-execute", &digest, now_epoch)
        .map_err(|_| FillRunError::VaultUnavailable)
}

/// The agent side of delegated execution: consume the minted approval,
/// re-verify the vault revision exactly, then fill without any
/// terminal interaction — the authorization already happened in the
/// human ceremony. Every substitution — plan bytes, input drift,
/// destination rewrite, vault mutation — voids the binding before
/// any byte is written.
pub fn execute_fill_delegated(
    plan_bytes: &[u8],
    input_bytes: &[u8],
    output_path: &Path,
    vault_directory: &Path,
    registry_directory: &Path,
    approval_token: &str,
    now_epoch: i64,
) -> Result<FillReceipt, FillRunError> {
    let plan_text = std::str::from_utf8(plan_bytes).map_err(|_| FillRunError::PlanMalformed)?;
    let plan = parse_plan(plan_text)?;
    use sha2::Digest;
    let actual = format!("{:x}", sha2::Sha256::digest(input_bytes));
    if actual != plan.input_sha256 {
        return Err(FillRunError::InputDrift);
    }
    let vault = vault::load(vault_directory).map_err(|_| FillRunError::VaultUnavailable)?;
    let revision = vault.revision();
    let Some(output_string) = crate::approvals::canonical_destination_string(output_path) else {
        return Err(FillRunError::Fill(FillError::Io));
    };
    let plan_digest = format!("{:x}", sha2::Sha256::digest(plan_bytes));
    let digest = crate::approvals::param_digest(
        "form-fill-execute",
        &[
            &plan.input_sha256,
            &output_string,
            &revision.to_string(),
            &plan_digest,
        ],
    );
    crate::approvals::consume(
        registry_directory,
        approval_token,
        "form-fill-execute",
        &digest,
        now_epoch,
    )
    .map_err(|_| FillRunError::AuthorizationUnavailable)?;
    // Approval consumed — resolve and execute. Missing references at
    // this point mean vault substitution after approval, failing closed.
    let mut resolved: Vec<(String, String)> = Vec::new();
    for (target, value_ref) in &plan.mappings {
        let Some(value) = vault.field_value(&plan.identity_ref, value_ref) else {
            return Err(FillRunError::ReferenceMissing);
        };
        resolved.push((target.clone(), value));
    }
    let mapping_refs: Vec<(&str, &str)> = resolved
        .iter()
        .map(|(t, v)| (t.as_str(), v.as_str()))
        .collect();
    // Representation discipline: the registry digest binds the
    // canonical destination, but the inner fill approval must match
    // what execute_fill itself verifies — the display string of the
    // exact path it writes. Mixing the two layers voids valid fills.
    let display_string = output_path.display().to_string();
    let review = crate::fill_approval::FillReview {
        document_sha256: &plan.input_sha256,
        mappings: &mapping_refs,
        output_path: &display_string,
    };
    let approval = crate::fill_approval::approve_fill(&review, true, now_epoch)
        .map_err(|_| FillRunError::AuthorizationUnavailable)?;
    execute_fill(
        input_bytes,
        &approval,
        &mapping_refs,
        &plan.input_sha256,
        output_path,
    )
    .map_err(FillRunError::Fill)?;
    Ok(FillReceipt {
        fields_filled: resolved.len(),
        persistent_write: true,
    })
}
