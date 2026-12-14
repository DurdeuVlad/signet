//! Identity-bound token selection resolution (slice 15.04).
//!
//! A resolution binds an approved identity, token and certificate triplet
//! against the vault's records before any PIN retrieval, login or signing
//! can occur. Authority is never inferred from names, certificate subjects
//! or provider strings: the match is the explicit enrolled link plus the
//! explicit fingerprint set. Ambiguous observable selectors and mutated
//! vault state reject closed rather than degrading to a guess, and an
//! identity-bound request can never silently become a standalone one —
//! the standalone shape does not exist in this surface at all.

// Accepted platform limits, documented honestly:
// - Indistinguishable clones within a single reader cannot be detected.
// - Revision comparison detects mutation through this software but not
//   byte-level vault-file replay (restoring a backup preserves the
//   revision counter). Filesystem protection of the vault directory is
//   the boundary for that attack, not this module.
// - The safe composition is `resolve_under_guard`: bare `resolve` against
//   a vault loaded outside the critical section has a mutation window
//   between load and guard acquisition and exists only for testing.

use crate::vault::{self, Vault};
use std::path::Path;

/// What the user approved: the exact triplet plus the vault revision at
/// approval time. Any mutation before token use invalidates the binding.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApprovedBinding {
    pub identity_id: String,
    pub token_id: String,
    /// Exact certificate SHA-256 fingerprint approved for this operation —
    /// compared byte-for-byte, never derived from subject or issuer.
    pub certificate_sha256: String,
    /// Vault revision observed when the user approved. Capture-time
    /// staleness is detection, not a race: approval after mutation requires
    /// a fresh binding.
    pub vault_revision: u64,
}

/// One observable token as seen at resolution time: the selector the
/// hardware or fixture reports plus the certificate it presents.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObservedToken {
    pub selector: String,
    pub certificate_sha256: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResolveFailure {
    /// The vault changed since approval — unlink, PIN edit, any write.
    /// The plan is invalidated before the token is touched (ID19).
    VaultMutatedSinceApproval,
    /// The identity is not linked to this token, or either record is
    /// absent. No inference from names or subjects can substitute (ID18).
    LinkNotApproved,
    /// The presented certificate is outside the token's explicitly
    /// enrolled fingerprint set (ID18).
    CertificateNotApproved,
    /// No observable token presents the enrolled selector, so the
    /// approved hardware is absent.
    TokenNotPresent,
    /// More than one observable token presents the enrolled selector —
    /// cloned or duplicated ambiguity rejects closed (ID20).
    /// Indistinguishable clones within a single reader remain a
    /// documented unresolved platform limit, not something we can detect.
    AmbiguousSelector,
}

impl ResolveFailure {
    pub fn reason(self) -> &'static str {
        match self {
            Self::VaultMutatedSinceApproval => "vault-mutated-since-approval",
            Self::LinkNotApproved => "link-not-approved",
            Self::CertificateNotApproved => "certificate-not-approved",
            Self::TokenNotPresent => "token-not-present",
            Self::AmbiguousSelector => "ambiguous-token-selector",
        }
    }
}

/// The resolved, validated binding. Construction is only possible through
/// `resolve`, so downstream consumers receive a proof shape rather than
/// re-validating.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Resolution {
    pub identity_id: String,
    pub token_id: String,
    pub certificate_sha256: String,
}

/// Resolve an approved binding against current vault state and observable
/// tokens. This is pure validation — it performs no PIN retrieval, login
/// or signing, and every failure fires before any of those could begin.
pub fn resolve(
    vault: &Vault,
    binding: &ApprovedBinding,
    observable: &[ObservedToken],
) -> Result<Resolution, ResolveFailure> {
    // Mutation invalidates first: a vault write of any kind — including an
    // unlink or PIN edit — means the approval no longer describes reality.
    if vault.revision() != binding.vault_revision {
        return Err(ResolveFailure::VaultMutatedSinceApproval);
    }
    // The approved link must still exist exactly: identity ↔ token.
    if !vault
        .linked_tokens(&binding.identity_id)
        .iter()
        .any(|linked| linked == &binding.token_id)
    {
        return Err(ResolveFailure::LinkNotApproved);
    }
    // The certificate must be inside the token's enrolled fingerprint set
    // and equal the approved fingerprint — explicit membership, no subject
    // or issuer inference.
    let enrolled = vault.token_certificates(&binding.token_id);
    if !enrolled.iter().any(|c| c == &binding.certificate_sha256) {
        return Err(ResolveFailure::CertificateNotApproved);
    }
    // The enrolled selector must be observable exactly once. Zero means
    // absent hardware; two or more is ambiguity and rejects closed.
    let selector = vault
        .token_selector(&binding.token_id)
        .ok_or(ResolveFailure::LinkNotApproved)?;
    let matching: Vec<&ObservedToken> = observable
        .iter()
        .filter(|seen| seen.selector == selector)
        .collect();
    match matching.len() {
        0 => Err(ResolveFailure::TokenNotPresent),
        1 => {
            if matching[0].certificate_sha256 != binding.certificate_sha256 {
                return Err(ResolveFailure::CertificateNotApproved);
            }
            Ok(Resolution {
                identity_id: binding.identity_id.clone(),
                token_id: binding.token_id.clone(),
                certificate_sha256: binding.certificate_sha256.clone(),
            })
        }
        _ => Err(ResolveFailure::AmbiguousSelector),
    }
}

/// The one safe composition — acquire the guard, load the vault inside
/// the critical section, then resolve. Resolution against a vault loaded
/// before guard acquisition has a mutation window between the read and
/// the lock; this helper closes that window structurally by construction.
/// The returned guard must live across the token invocation itself.
pub fn resolve_under_guard(
    directory: &Path,
    binding: &ApprovedBinding,
    observable: &[ObservedToken],
) -> Result<(Resolution, TokenCallGuard), ResolveFailure> {
    let guard = TokenCallGuard::acquire(directory).map_err(|_| {
        // A writer holds the lock: mutation may be in flight, so no
        // resolution against possibly-mid-write state is permitted.
        ResolveFailure::VaultMutatedSinceApproval
    })?;
    let vault = vault::load(directory).map_err(|_| ResolveFailure::VaultMutatedSinceApproval)?;
    let resolution = resolve(&vault, binding, observable)?;
    Ok((resolution, guard))
}

/// Cross-process mutation guard for the token call itself (ID19): the
/// vault's exclusive write lock is held for the lifetime of the guard, so
/// a concurrent unlink or PIN edit — which requires that same lock —
/// blocks or fails rather than mutating mid-call. The revision check at
/// resolution time covers mutation before approval; this guard covers
/// mutation during the token invocation.
pub struct TokenCallGuard {
    _lock: std::fs::File,
}

impl TokenCallGuard {
    /// Acquire the vault write lock for the duration of the token call.
    /// Failure to acquire means a writer is active — the operation must
    /// not proceed on possibly-mid-mutation state.
    pub fn acquire(directory: &Path) -> Result<Self, vault::VaultError> {
        Ok(Self {
            _lock: vault::lock_file(directory)?,
        })
    }
}
