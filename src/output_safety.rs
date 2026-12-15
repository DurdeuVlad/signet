//! Output-boundary text rules shared by human and machine renderers.
//!
//! Exact-match scrubbing is not the primary control because transformed or partial
//! copies can evade it. Results therefore use closed machine identifiers, typed
//! diagnostics, omission of unneeded input echoes, and bounded display validation.

pub const MAX_MACHINE_TEXT_LEN: usize = 64;
pub const MAX_HUMAN_TEXT_LEN: usize = 256;
pub const MAX_DISPLAY_CHARS: usize = 512;
pub const MAX_WARNINGS: usize = 8;
pub const REDACTED_MACHINE_TEXT: &str = "output-field-redacted";
pub const REDACTED_HUMAN_TEXT: &str = "Output field redacted.";
pub const REDACTED_VALUE: &str = "[redacted]";

const OPERATIONS: &[&str] = &[
    "batch-preview",
    "cli",
    "crypto-decrypt-approve",
    "crypto-decrypt-execute",
    "crypto-decrypt-preview",
    "crypto-encrypt-approve",
    "crypto-encrypt-execute",
    "crypto-encrypt-preview",
    "document-preview",
    "doctor-preview",
    "doctor-run",
    "cert-export",
    "cert-export-approve",
    "cert-export-preview",
    "cert-inspect",
    "form-inspect",
    "form-fill",
    "form-preview",
    "file-hash",
    "help",
    "identity-list",
    "identity-setup",
    "inspect-path",
    "pdf-inspect",
    "pdf-parse-check",
    "pdf-sign-execute",
    "pdf-sign-preview",
    "pdf-verify-integrity",
    "plan-validate",
    "timestamp-preview",
    "token-auth",
    "token-list",
    "token-select",
    "token-export-certificate",
    "version",
];

const WARNINGS: &[&str] = &[
    "cbc-envelope-integrity-not-provided",
    "catalog-hints-not-authorization",
    "certificate-metadata-not-trust-evidence",
    "certificate-trust-not-checked",
    "checks-proposed-not-run",
    "declared-page-geometry-not-pdf-verified",
    "diagnostic-preview-not-signing-or-trust-evidence",
    "digest-not-authorization",
    "entitlement-pricing-and-qualification-unknown",
    "fixture-backed-discovery-not-live-token",
    "integrity-not-authorization-or-legal-validity",
    "key-capability-not-signing-proof",
    "network-destinations-require-separate-authorization",
    "output-writability-test-requires-explicit-request",
    "pdf-structure-only-not-validation",
    "pdf-validation-not-performed",
    "physical-locality-and-os-network-unverified",
    "preview-not-a-signature-or-authorization",
    "revocation-not-checked",
    "rotation-cropbox-and-userunit-not-evaluated",
    "signature-validation-and-trust-not-performed",
    "source-certificate-and-token-not-accessed",
    "offline-no-tsa-or-token-contacted",
    "pin-not-stored",
    "profile-conformance-not-independently-verified",
];

const REASONS: &[&str] = &[
    "absolute-drive-path-required",
    "access-denied",
    "ambiguous-file-name",
    "batch-manifest-too-large",
    "batch-manifest-invalid",
    "batch-live-validation-failed",
    "batch-journal-unavailable",
    "batch-signing-unavailable",
    "certificate-unresolved",
    "batch-partial",
    "catalog-busy",
    "credential-in-endpoint",
    "catalog-io-failure",
    "catalog-location-unavailable",
    "catalog-operation-failed",
    "catalog-unavailable",
    "catalog-write-unknown",
    "device-object",
    "device-or-verbatim-namespace",
    "destination-exists",
    "duplicate-recipients-block-execution",
    "encrypt-input-unreadable",
    "envelope-input-oversized",
    "envelope-malformed",
    "envelope-no-recipients",
    "envelope-platform-failure",
    "envelope-recipient-certificate-malformed",
    "input-read-failed",
    "approval-registry-unavailable",
    "decrypt-envelope-malformed",
    "decrypt-no-matching-key",
    "decrypt-platform-failure",
    "pfx-import-failed",
    "recipient-certificate-malformed",
    "recipient-problems-block-execution",
    "recipient-read-failed",
    "duplicate-input-identity",
    "duplicate-item-id",
    "duplicate-name",
    "duplicate-output-identity",
    "file-path-required",
    "filesystem-info-unavailable",
    "filesystem-unsupported",
    "identity-not-found",
    "indeterminate-trust",
    "input-changed-while-reading",
    "input-digest-mismatch",
    "input-exceeds-64-mib",
    "input-output-alias",
    "input-read-failed",
    "input-unreadable",
    "invalid-arguments",
    "invalid-input",
    "invalid-name",
    "invalid-plan",
    "invalid-preview-page",
    "pdf-preview-input-unsupported",
    "pdf-preview-renderer-unavailable",
    "invalid-signature",
    "invalid-signature-placement",
    "invalid-tsa-endpoint",
    "io-failure",
    "live-token-discovery-unsupported",
    "metadata-unavailable",
    "missing-token",
    "non-local-volume",
    "not-a-directory",
    "not-a-file",
    "offline-or-virtualized",
    "operation-blocked",
    "operational-failure",
    "outcome-unknown",
    "parent-traversal-rejected",
    "path-not-found",
    "path-open-failed",
    "pdf-decompressed-limit-exceeded",
    "pdf-encrypted-unsupported",
    "pdf-integrity-indeterminate",
    "pdf-malformed",
    "pdf-page-geometry-unsupported",
    "pdf-parser-limit-exceeded",
    "pdf-unsupported",
    "placeholder-mode-unavailable",
    "plan-digest-mismatch",
    "live-signing-unsupported",
    "pdf-document-permissions-prohibit-signing",
    "plan-certificate-unresolved",
    "plan-expired",
    "plan-geometry-mismatch",
    "plan-input-digest-mismatch",
    "plan-output-conflict",
    "signing-authorization-mismatch",
    "signing-authorization-missing",
    "approval-registry-unavailable",
    "cert-export-discovery-failed",
    "cert-export-invalid-criteria",
    "cert-export-not-found",
    "cert-export-ambiguous",
    "cert-export-destination-exists",
    "cert-export-plan-unreadable",
    "cert-export-plan-oversized",
    "cert-export-plan-malformed",
    "cert-export-publish-failed",
    "cert-export-plan-out-publish-failed",
    "cert-inspect-discovery-failed",
    "cert-inspect-invalid-criteria",
    "cert-inspect-not-found",
    "cert-inspect-ambiguous",
    "form-inspect-malformed",
    "mapping-too-large",
    "mapping-malformed",
    "mapping-unknown-schema",
    "mapping-invalid-identity-ref",
    "mapping-invalid-target",
    "mapping-invalid-value-ref",
    "mapping-literal-value-rejected",
    "mapping-duplicate-target",
    "mapping-too-many",
    "mapping-empty",
    "mapping-unreadable",
    "plan-out-publish-failed",
    "authorization-unavailable",
    "fill-plan-malformed",
    "fill-plan-too-large",
    "fill-input-drifted-since-review",
    "fill-reference-missing-fails-closed",
    "fill-identity-missing",
    "fill-declined-by-user",
    "fill-vault-changed-reapproval-required",
    "fill-vault-unavailable",
    "input-unreadable",
    "plan-unreadable",
    "authorization-unbound-refused",
    "authorization-missing",
    "authorization-mismatch",
    "declined-by-user",
    "approval-invalid",
    "plan-invalid",
    "plan-expired",
    "plan-incomplete",
    "input-mismatch-plan-binding",
    "transport-failed-never-retried",
    "response-invalid-never-untimestamped-success",
    "output-collision",
    "output-unwritable",
    "platform-unavailable",
    "form-inspect-unsupported",
    "plan-too-large",
    "private-console-unavailable",
    "relative-open-unsupported",
    "reparse-point",
    "sharing-violation",
    "certificate-ambiguous",
    "certificate-not-found",
    "invalid-export-criteria",
    "fixture-unreadable",
    "export-outcome-unknown",
    "destination-rejected",
    "invalid-selection-criteria",
    "key-association-ambiguous-or-missing",
    "authentication-unavailable",
    "credential-not-persisted",
    "no-enrolled-tokens",
    "pin-rejected",
    "vault-unavailable",
    "token-locked",
    "token-selector-unknown",
    "token-ambiguous",
    "auth-cancelled",
    "token-fixture-unreadable",
    "token-fixture-invalid",
    "token-not-found",
    "unc-network-namespace",
    "unknown-batch-schema-version",
    "unknown-plan-schema-version",
    "unknown-profile",
    "unsupported-batch-operation",
    "unsupported-plan-operation",
    "unsupported-path-component",
    "volume-mapping-ambiguous",
    "volume-mapping-unavailable",
    "volume-open-failed",
];

const MESSAGES: &[&str] = &[
    "Batch partially failed.",
    "Certificate export failed.",
    "Duplicate normalized identity name.",
    "Encrypted PDFs are unsupported; no document content is returned.",
    "Authentication is unavailable in this version.",
    "No tokens are enrolled.",
    "The private vault is unavailable.",
    "Authentication cancelled or incomplete.",
    "The credential could not be persisted.",
    "The PIN was rejected; no retry or deletion occurred.",
    "The token is locked.",
    "Identity catalog busy.",
    "Identity catalog input or output failed.",
    "Identity catalog location unavailable.",
    "Identity catalog operation failed.",
    "Identity catalog unavailable.",
    "Identity catalog write outcome unknown.",
    "Identity not found.",
    "Input changed while reading.",
    "Input exceeds the 64 MiB size limit.",
    "Input hashing failed.",
    "PDF signing execution failed.",
    "Live signing is unsupported in this environment.",
    "Token selection failed.",
    "Input or output failed.",
    "Invalid identity name.",
    "Invalid input path.",
    "Invalid input.",
    "Invalid or unsigned document.",
    "Invalid PDF signing preview plan.",
    "Invalid reviewable plan.",
    "Operation blocked.",
    "Operation failed.",
    "Outcome unknown; reconcile first.",
    "PDF input is invalid or unsupported.",
    "PDF input reading failed.",
    "PDF signature integrity is indeterminate.",
    "Path blocked.",
    "Private local console unavailable.",
    "Required token unavailable.",
    "Trust evidence unavailable.",
    "Unsupported command line.",
    "Inspection unsupported.",
];

pub(crate) fn operation_or_redacted(text: &'static str) -> &'static str {
    schema_machine_or_redacted(text, OPERATIONS)
}

pub(crate) fn warning_or_redacted(text: &'static str) -> &'static str {
    schema_machine_or_redacted(text, WARNINGS)
}

pub(crate) fn reason_or_redacted(text: &'static str) -> &'static str {
    schema_machine_or_redacted(text, REASONS)
}

pub(crate) fn message_or_redacted(text: &'static str) -> &'static str {
    if is_bounded_ascii(text, MAX_HUMAN_TEXT_LEN) && MESSAGES.contains(&text) {
        text
    } else {
        REDACTED_HUMAN_TEXT
    }
}

fn schema_machine_or_redacted(text: &'static str, schema: &[&str]) -> &'static str {
    if is_machine_text(text) && schema.contains(&text) {
        text
    } else {
        REDACTED_MACHINE_TEXT
    }
}

pub(crate) fn machine_or_redacted(text: &str) -> &str {
    if is_machine_text(text) {
        text
    } else {
        REDACTED_MACHINE_TEXT
    }
}

pub fn is_machine_text(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_MACHINE_TEXT_LEN
        && text.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'-' | b'_' | b'.' | b'/')
        })
}

pub fn is_bounded_ascii(text: &str, max_len: usize) -> bool {
    !text.is_empty()
        && text.len() <= max_len
        && text.bytes().all(|byte| (b' '..=b'~').contains(&byte))
}

/// Return whether dynamic display text is bounded and safe for one output line.
/// Unicode is allowed, but control, line/paragraph-separator and bidirectional-control characters are not.
pub fn is_display_text(text: &str, max_chars: usize) -> bool {
    (1..=max_chars).contains(&text.chars().count())
        && !text.chars().any(|character| {
            character.is_control()
                || matches!(
                    character,
                    '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                )
        })
}

pub fn display_or_redacted(text: &str, max_chars: usize) -> &str {
    if is_display_text(text, max_chars) {
        text
    } else {
        REDACTED_VALUE
    }
}

pub fn is_sha256_hex(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub fn digest_or_redacted(text: &str) -> &str {
    if is_sha256_hex(text) {
        text
    } else {
        REDACTED_MACHINE_TEXT
    }
}
