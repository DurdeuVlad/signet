use std::fmt::Write;

use crate::{
    batch_preview::BatchPreview,
    diagnostics::{DoctorPreview, DoctorRun},
    form_inspect::FormInspection,
    form_preview::FormPreview,
    identity::IdentityEntry,
    output_safety::{
        MAX_DISPLAY_CHARS, MAX_WARNINGS, digest_or_redacted, display_or_redacted,
        machine_or_redacted, message_or_redacted, operation_or_redacted, reason_or_redacted,
        warning_or_redacted,
    },
    pdf_parse::{MAX_BYTE_RANGE_VALUES, MAX_OBJECTS, SignatureFieldReport},
    pdf_preview::DocumentPreview,
    pdf_sign::{DocumentSignPreview, PdfSignPreview},
    pdf_verify::PdfVerifyReport,
    timestamp_preview::TimestampPreview,
    token::{CertInspection, DiscoveryReport, ExportPreview, SelectionReport},
};

pub const SCHEMA_VERSION: &str = "1.0";
const CLI_USAGE: &str = "signet [--json] [--help | --version] | signet inspect-path [--json] PATH | signet file hash [--json] PATH | signet pdf parse-check [--json] PATH | signet pdf inspect [--json] PATH | signet pdf verify-integrity [--json] PATH [--trust-anchor FILE]... [--crl FILE]... [--ocsp FILE]... [--online] | signet document preview [--json] PATH --page N [--rect X,Y,W,H] [--preview-out IMAGE] | signet pdf-sign preview [--json] INPUT --output PATH --certificate SHA256 [--page N --rect X,Y,W,H] | signet batch preview [--json] < MANIFEST | signet token list [--fixture PATH] [--json] | signet identity list [--json] | signet identity setup [--json] | signet doctor preview [--offline] [--checks LIST] [--network-target URL]... [--json] | signet plan validate [EXPECTED_DIGEST] [--json] < PLAN | signet mcp serve --stdio";
const HELP_DETAIL: &str = "inspect-path opens a file read-only without reading its contents; file hash reports SHA-256 and byte length for bounded input bytes and is not PDF validation; pdf parse-check performs only bounded structural parsing; pdf inspect reports unauthenticated signature-field metadata without cryptographic validation; pdf verify-integrity verifies byte-range coverage, CMS integrity, later-revision modifications, certificate-chain trust against explicit anchors and validated revocation evidence offline by default, with opt-in bounded online CRL retrieval; document preview reports bounded page geometry and unsigned placement without token or network access, and with --preview-out renders the page locally through the Windows in-box rasterizer into an explicitly requested new file carrying a visible unsigned-preview overlay; pdf-sign preview inspects the input document and produces a canonical unsigned signing plan binding source hash, real page geometry, certificate fingerprint and field name without token, network or write activity; batch preview validates an explicit manifest and reads only declared input bytes for bounded hashes without token, network, output, journal or execution effects; token list reads an explicit synthetic fixture only and never logs in because live PKCS#11 discovery is not implemented; identity list reads only the public catalog; identity setup manages catalog names and encrypted private vault fields through hidden interactive prompts only; doctor preview lists proposed diagnostics without running them (checks: pkcs11-module, token-visibility, certificate-selection, clock, trust-source, output-directory); plan validate checks a reviewable plan without authorizing execution; mcp serve exposes discovery plus the read-only pdf_verify_inspect/pdf_verify_run verification tools matching CLI semantics; signing execution and token links are not implemented yet";
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    Success,
    Invalid,
    Indeterminate,
    Blocked,
    Unknown,
    Failed,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Invalid => "invalid",
            Self::Indeterminate => "indeterminate",
            Self::Blocked => "blocked",
            Self::Unknown => "unknown",
            Self::Failed => "failed",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorKind {
    InvalidInput,
    InvalidSignature,
    IndeterminateTrust,
    MissingToken,
    IoFailure,
    OperationBlocked,
    OperationalFailure,
    Unknown,
    BatchPartial,
}

impl ErrorKind {
    fn spec(self) -> (Status, u8, &'static str, &'static str) {
        use ErrorKind::*;
        use Status::{Blocked, Failed, Indeterminate, Invalid, Unknown as StatusUnknown};
        match self {
            InvalidInput => (Invalid, 2, "invalid-input", "Invalid input."),
            InvalidSignature => (
                Invalid,
                3,
                "invalid-signature",
                "Invalid or unsigned document.",
            ),
            IndeterminateTrust => (
                Indeterminate,
                4,
                "indeterminate-trust",
                "Trust evidence unavailable.",
            ),
            MissingToken => (Blocked, 5, "missing-token", "Required token unavailable."),
            IoFailure => (Failed, 6, "io-failure", "Input or output failed."),
            OperationBlocked => (Blocked, 3, "operation-blocked", "Operation blocked."),
            OperationalFailure => (Failed, 6, "operational-failure", "Operation failed."),
            Unknown => (
                StatusUnknown,
                6,
                "outcome-unknown",
                "Outcome unknown; reconcile first.",
            ),
            BatchPartial => (Failed, 7, "batch-partial", "Batch partially failed."),
        }
    }
}

pub struct SemanticError {
    kind: ErrorKind,
    code: &'static str,
    message: &'static str,
}

impl SemanticError {
    pub fn new(kind: ErrorKind, code: &'static str, message: &'static str) -> Self {
        Self {
            kind,
            code,
            message,
        }
    }

    pub fn canonical(kind: ErrorKind) -> Self {
        let (_, _, code, message) = kind.spec();
        Self::new(kind, code, message)
    }

    pub fn with_code(kind: ErrorKind, code: &'static str) -> Self {
        let (_, _, _, message) = kind.spec();
        Self::new(kind, code, message)
    }

    fn status(&self) -> Status {
        self.kind.spec().0
    }

    fn exit_code(&self) -> u8 {
        self.kind.spec().1
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ResultData {
    Empty,
    InspectPath,
    Help,
    Version,
    FileHash {
        sha256: String,
        byte_length: u64,
        limit_bytes: u64,
    },
    DoctorPreview(Box<DoctorPreview>),
    DoctorRun(Box<DoctorRun>),
    CertInspection(Box<CertInspection>),
    CertExportPreview(Box<ExportPreview>, bool),
    CertExport {
        fingerprint: Box<str>,
        output: Box<str>,
        byte_length: usize,
    },
    FormInspection(Box<FormInspection>, String),
    FormPreview(Box<FormPreview>),
    FormFill {
        fields_filled: usize,
        persistent_write: bool,
    },
    IdentityList(Vec<IdentityEntry>),
    TokenList(Box<DiscoveryReport>),
    TokenSelect(Box<SelectionReport>),
    Plan {
        digest: Box<str>,
    },
    BatchPreview(Box<BatchPreview>),
    BatchExecute(Box<crate::batch_execute::BatchExecution>),
    PdfSignPreview(Box<PdfSignPreview>),
    DocumentSignPreview(Box<DocumentSignPreview>),
    DocumentPreview(Box<DocumentPreview>),
    TimestampPreview(Box<TimestampPreview>),
    TimestampExecute(Box<crate::timestamp_execute::TimestampReceipt>),
    PdfParse {
        byte_length: u64,
        limit_bytes: u64,
    },
    PdfInspect(Box<PdfInspectData>),
    PdfVerify(Box<PdfVerifyReport>),
    CryptoEncryptPreview(Box<crate::encrypt_preview::EncryptPreview>),
    CryptoEncryptExecute {
        recipient_count: u32,
        byte_length: u64,
    },
    CryptoDecryptPreview(Box<crate::encrypt_preview::EnvelopePreview>),
    CryptoDecryptExecute {
        byte_length: u64,
    },
    CryptoApprove {
        token: String,
        expires_epoch: i64,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PdfInspectData {
    pub sha256: String,
    pub byte_length: u64,
    pub limit_bytes: u64,
    pub pdf_state: &'static str,
    pub signature_state: &'static str,
    pub signature_fields: Option<Vec<SignatureFieldReport>>,
}

pub struct ResultEnvelope {
    operation: &'static str,
    data: ResultData,
    warnings: &'static [&'static str],
    error: Option<SemanticError>,
}

impl ResultEnvelope {
    pub fn success(
        operation: &'static str,
        data: ResultData,
        warnings: &'static [&'static str],
    ) -> Self {
        Self {
            operation,
            data,
            warnings,
            error: None,
        }
    }

    pub fn failure(operation: &'static str, error: SemanticError) -> Self {
        Self::failure_with_data(operation, ResultData::Empty, &[], error)
    }

    pub fn failure_with_data(
        operation: &'static str,
        data: ResultData,
        warnings: &'static [&'static str],
        error: SemanticError,
    ) -> Self {
        Self {
            operation,
            data,
            warnings,
            error: Some(error),
        }
    }

    pub fn status(&self) -> Status {
        self.error
            .as_ref()
            .map_or(Status::Success, SemanticError::status)
    }

    pub fn exit_code(&self) -> u8 {
        self.error.as_ref().map_or(0, SemanticError::exit_code)
    }

    pub fn render_json(&self) -> String {
        let error = self.error.as_ref().map_or_else(
            || "null".to_string(),
            |error| {
                format!(
                    "{{\"code\":{},\"message\":{},\"retryable\":false}}",
                    json_string(reason_or_redacted(error.code)),
                    json_string(message_or_redacted(error.message))
                )
            },
        );
        format!(
            "{{\"schema_version\":{},\"operation\":{},\"status\":{},\"data\":{},\"warnings\":{},\"error\":{}}}",
            json_string(SCHEMA_VERSION),
            json_string(operation_or_redacted(self.operation)),
            json_string(self.status().as_str()),
            self.data_json(),
            json_array(self.warnings),
            error
        )
    }

    pub fn render_human(&self) -> String {
        let mut output = format!(
            "schema_version={SCHEMA_VERSION}\noperation={}\nstatus={}",
            operation_or_redacted(self.operation),
            self.status().as_str()
        );
        match &self.data {
            ResultData::Empty => {}
            ResultData::InspectPath => output.push_str("\naccess=read-only\ncontents_read=false"),
            ResultData::Help => {
                output.push_str(&format!("\nusage={CLI_USAGE}\ndetail={HELP_DETAIL}"))
            }
            ResultData::Version => {
                output.push_str(&format!("\nversion={}", env!("CARGO_PKG_VERSION")))
            }
            ResultData::FileHash {
                sha256,
                byte_length,
                limit_bytes,
            } => {
                write!(
                    output,
                    "\nsha256={}\nbyte_length={byte_length}\nlimit_bytes={limit_bytes}",
                    digest_or_redacted(sha256)
                )
                .expect("writing to a string");
            }
            ResultData::Plan { digest } => write!(
                output,
                "
validation=schema-only
execution_authorization=none
digest={}",
                digest_or_redacted(digest)
            )
            .expect("writing to a string"),
            ResultData::BatchPreview(preview) => write!(
                output,
                "\ndata={}",
                serde_json::to_string(&sanitized_batch_preview(preview))
                    .expect("batch preview serialization")
            )
            .expect("writing to a string"),
            ResultData::DocumentSignPreview(preview) => write!(
                output,
                "\ndata={}",
                serde_json::to_string(&sanitized_document_sign_preview(preview))
                    .expect("sign preview serialization")
            )
            .expect("writing to a string"),
            ResultData::PdfSignPreview(preview) => {
                let preview = sanitized_pdf_sign_preview(preview);
                write!(
                    output,
                    "\ninput_sha256={}\noutput_identity={}\ncertificate_sha256={}\nvalidation={}\nplan_executable={}\npreview_not_signed={}\npreview_file_read={}\npreview_token_access={}\npreview_network_access={}\npreview_persistent_write={}",
                    preview.input_sha256,
                    preview.output_identity,
                    preview.certificate_sha256,
                    preview.validation,
                    preview.plan_executable,
                    preview.preview_not_signed,
                    preview.preview_file_read,
                    preview.preview_token_access,
                    preview.preview_network_access,
                    preview.preview_persistent_write
                )
                .expect("writing to a string");
                if let Some(placement) = &preview.placement {
                    write!(
                        output,
                        "\nplacement=present\nplacement.page={}\nplacement.declared_page_count={}\nplacement.rect_millionths={}\nplacement.coordinate_space={}\nplacement.unit={}\nplacement.rotation_transform={}",
                        placement.page,
                        placement.declared_page_count,
                        serde_json::to_string(&placement.rect_millionths)
                            .expect("array serialization"),
                        placement.coordinate_space,
                        placement.unit,
                        placement.rotation_transform
                    )
                    .expect("writing to a string");
                } else {
                    output.push_str("\nplacement=none");
                }
            }
            ResultData::TimestampPreview(preview) => write!(
                output,
                "
data={}",
                serde_json::to_string(&sanitized_timestamp_preview(preview))
                    .expect("timestamp preview serialization")
            )
            .expect("writing to a string"),
            ResultData::TimestampExecute(receipt) => write!(
                output,
                "
token_sha256={}
signer_sha256={}
plan_sha256={}",
                receipt.token_sha256, receipt.signer_sha256, receipt.plan_sha256
            )
            .expect("writing to a string"),
            ResultData::BatchExecute(execution) => write!(
                output,
                "
aggregate={}
succeeded={}
blocked={}
failed={}
unknown={}",
                execution.aggregate,
                execution.succeeded,
                execution.blocked,
                execution.failed,
                execution.unknown
            )
            .expect("writing to a string"),
            ResultData::DocumentPreview(preview) => write_document_preview(&mut output, preview),
            ResultData::PdfParse {
                byte_length,
                limit_bytes,
            } => write!(
                output,
                "
parseable=true
byte_length={byte_length}
limit_bytes={limit_bytes}"
            )
            .expect("writing to a string"),
            ResultData::PdfInspect(inspect) => {
                let clean = sanitized_inspect(inspect);
                let text = |key| clean[key].as_str().expect("sanitized text");
                write!(
                    output,
                    "\nsha256={}\nbyte_length={}\nlimit_bytes={}\npdf_state={}\nsignature_state={}\nsignature_fields={}",
                    text("sha256"),
                    clean["byte_length"],
                    clean["limit_bytes"],
                    text("pdf_state"),
                    text("signature_state"),
                    clean["signature_fields"]
                )
                .expect("writing to a string");
            }
            ResultData::PdfVerify(verify) => {
                let clean = sanitized_verify(verify);
                write!(
                    output,
                    "\nsha256={}\nbyte_length={}\ndocument_integrity={}\nnetwork_mode={}\nsignatures={}",
                    clean["sha256"].as_str().expect("digest"),
                    clean["byte_length"],
                    clean["document_integrity"].as_str().expect("integrity"),
                    clean["network_mode"].as_str().expect("network mode"),
                    clean["signatures"]
                )
                .expect("writing to a string");
            }
            ResultData::CertExportPreview(preview, plan_written) => {
                write!(
                    output,
                    "\nfingerprint={}\ncertificate_type={}\nder_byte_length={}\noutput={}\ndestination_absent={}\nplan_written={}\ncertificate_written=false",
                    machine_or_redacted(&preview.fingerprint),
                    display_or_redacted(&preview.certificate_type, 80),
                    preview.der_byte_length,
                    display_or_redacted(&preview.output, MAX_DISPLAY_CHARS),
                    preview.destination_absent,
                    plan_written,
                )
                .expect("writing to a string");
            }
            ResultData::CertExport {
                fingerprint,
                output: destination,
                byte_length,
            } => {
                write!(
                    output,
                    "\nfingerprint={}\noutput={}\nbyte_length={}\npublic_only=true",
                    machine_or_redacted(fingerprint.as_ref()),
                    display_or_redacted(destination, MAX_DISPLAY_CHARS),
                    byte_length,
                )
                .expect("writing to a string");
            }
            ResultData::CertInspection(inspection) => {
                write!(
                    output,
                    "\ndiscovery_state={}\nlogin_used={}\ntoken_count={}\ncertificate_count={}",
                    machine_or_redacted(inspection.discovery_state),
                    inspection.login_used,
                    inspection.token_count,
                    inspection.certificate_count,
                )
                .expect("writing to a string");
                for (index, certificate) in inspection.certificates.iter().enumerate() {
                    let number = index + 1;
                    write!(
                        output,
                        "\ncert.{number}.fingerprint={}\ncert.{number}.type={}\ncert.{number}.issuer={}\ncert.{number}.not_before={}\ncert.{number}.not_after={}\ncert.{number}.key_capability={}\ncert.{number}.token_selector={}",
                        machine_or_redacted(&certificate.fingerprint),
                        display_or_redacted(&certificate.certificate_type, 80),
                        display_or_redacted(&certificate.issuer, MAX_DISPLAY_CHARS),
                        display_or_redacted(&certificate.not_before, 64),
                        display_or_redacted(&certificate.not_after, 64),
                        machine_or_redacted(certificate.key_capability),
                        machine_or_redacted(&certificate.token_selector),
                    )
                    .expect("writing to a string");
                }
            }
            ResultData::TokenList(report) => write!(
                output,
                "\ndiscovery={}",
                serde_json::to_string(report).expect("token serialization")
            )
            .expect("writing to a string"),
            ResultData::CryptoEncryptPreview(preview) => write!(
                output,
                "
input_sha256={}
input_len={}
recipients={}
algorithm_proposal={}
integrity={}",
                preview.input_sha256,
                preview.input_len,
                preview.recipients.len(),
                preview.algorithm_proposal,
                preview.integrity_note
            )
            .expect("writing to a string"),
            ResultData::CryptoEncryptExecute {
                recipient_count,
                byte_length,
            } => write!(
                output,
                "
recipients={recipient_count}
byte_length={byte_length}"
            )
            .expect("writing to a string"),
            ResultData::CryptoDecryptPreview(preview) => write!(
                output,
                "
recipients={}
key_availability={}
plaintext_obtained={}",
                preview.recipient_count, preview.key_availability, preview.plaintext_obtained
            )
            .expect("writing to a string"),
            ResultData::CryptoDecryptExecute { byte_length } => write!(
                output,
                "
byte_length={byte_length}"
            )
            .expect("writing to a string"),
            ResultData::CryptoApprove {
                token,
                expires_epoch,
            } => write!(
                output,
                "
token={token}
expires_epoch={expires_epoch}"
            )
            .expect("writing to a string"),
            ResultData::TokenSelect(report) => write!(
                output,
                "\nselection={}",
                serde_json::to_string(report).expect("selection serialization")
            )
            .expect("writing to a string"),
            ResultData::FormFill {
                fields_filled,
                persistent_write,
            } => write!(
                output,
                "
fields_filled={}
persistent_write={}",
                fields_filled, persistent_write
            )
            .expect("writing to a string"),
            ResultData::FormPreview(preview) => {
                write!(
                    output,
                    "
input_sha256={}
identity_ref={}
identity_existence={}
all_eligible={}
fit={}
output_policy={}
vault_unlocked={}
values_resolved={}
persistent_write={}
side_effects={}",
                    machine_or_redacted(&preview.input_sha256),
                    display_or_redacted(&preview.identity_ref, 80),
                    machine_or_redacted(preview.identity_existence),
                    preview.all_eligible,
                    machine_or_redacted(preview.fit),
                    machine_or_redacted(preview.output_policy),
                    preview.vault_unlocked,
                    preview.values_resolved,
                    preview.persistent_write,
                    machine_or_redacted(preview.side_effects),
                )
                .expect("writing to a string");
                for (index, entry) in preview.mappings.iter().take(128).enumerate() {
                    let number = index + 1;
                    write!(
                        output,
                        "
mapping.{number}.target={}
mapping.{number}.value_ref={}
mapping.{number}.eligibility={}",
                        display_or_redacted(&entry.target, 140),
                        machine_or_redacted(&entry.value_ref),
                        machine_or_redacted(entry.eligibility),
                    )
                    .expect("writing to a string");
                }
            }
            ResultData::FormInspection(inspection, sha256) => {
                write!(
                    output,
                    "\ninput_sha256={}\nhas_acroform={}\nneed_appearances={}\nxfa_present={}\nvalues_read={}",
                    machine_or_redacted(sha256),
                    inspection.has_acroform,
                    inspection.need_appearances,
                    inspection.xfa_present,
                    inspection.values_read
                )
                .expect("writing to a string");
                for (index, field) in inspection.fields.iter().take(256).enumerate() {
                    let number = index + 1;
                    write!(
                        output,
                        "\nfield.{number}.name={}\nfield.{number}.type={}\nfield.{number}.has_value={}\nfield.{number}.read_only={}\nfield.{number}.required={}",
                        display_or_redacted(&field.name, 80),
                        machine_or_redacted(&field.field_type),
                        field.has_value,
                        field.read_only,
                        field.required,
                    )
                    .expect("writing to a string");
                }
            }
            ResultData::DoctorRun(run) => {
                write!(
                    output,
                    "\nevaluation_time_utc={}\nchecks_run={}\nnetwork_mode={}\nnetwork_contact={}\ntoken_access={}\ntoken_login={}\nbrowser_launch={}\npersistent_write={}",
                    display_or_redacted(&run.evaluation_time_utc, 64),
                    run.checks_run,
                    machine_or_redacted(run.network_mode),
                    run.network_contact,
                    run.token_access,
                    run.token_login,
                    run.browser_launch,
                    run.persistent_write
                )
                .expect("writing to a string");
                for (index, check) in run.results.iter().enumerate() {
                    let number = index + 1;
                    write!(
                        output,
                        "\ncheck.{number}.id={}\ncheck.{number}.kind={}\ncheck.{number}.status={}\ncheck.{number}.reason={}\ncheck.{number}.elapsed_millis={}\ncheck.{number}.next_step={}",
                        machine_or_redacted(&check.id),
                        machine_or_redacted(check.kind),
                        machine_or_redacted(check.status),
                        machine_or_redacted(check.reason),
                        check.elapsed_millis,
                        display_or_redacted(check.next_step, MAX_DISPLAY_CHARS),
                    )
                    .expect("writing to a string");
                    for (obs_index, observation) in check.observations.iter().take(8).enumerate() {
                        write!(
                            output,
                            "\ncheck.{number}.observation.{}={}",
                            obs_index + 1,
                            display_or_redacted(observation, MAX_DISPLAY_CHARS),
                        )
                        .expect("writing to a string");
                    }
                }
            }
            ResultData::DoctorPreview(preview) => {
                write!(
                    output,
                    "\nchecks_run={}\nnetwork_mode={}\nnetwork_contact={}\nnetwork_authorization={}\ntoken_access={}\ntoken_login={}\nbrowser_launch={}\npersistent_write={}",
                    preview.checks_run,
                    machine_or_redacted(preview.network_mode),
                    preview.network_contact,
                    machine_or_redacted(preview.network_authorization),
                    preview.token_access,
                    preview.token_login,
                    preview.browser_launch,
                    preview.persistent_write
                )
                .expect("writing to a string");
                for (index, check) in preview.checks.iter().enumerate() {
                    let number = index + 1;
                    write!(
                        output,
                        "\ncheck.{number}.id={}\ncheck.{number}.kind={}\ncheck.{number}.state={}\ncheck.{number}.readiness={}\ncheck.{number}.description={}\ncheck.{number}.data_sent={}\ncheck.{number}.target={}\ncheck.{number}.side_effects={}",
                        machine_or_redacted(&check.id),
                        machine_or_redacted(check.kind),
                        machine_or_redacted(check.state),
                        machine_or_redacted(check.readiness),
                        display_or_redacted(check.description, MAX_DISPLAY_CHARS),
                        display_or_redacted(check.data_sent, MAX_DISPLAY_CHARS),
                        display_or_redacted(&check.target, MAX_DISPLAY_CHARS),
                        display_or_redacted(check.side_effects, MAX_DISPLAY_CHARS)
                    )
                    .expect("writing to a string");
                }
            }
            ResultData::IdentityList(entries) => {
                for (index, entry) in entries.iter().take(256).enumerate() {
                    write!(
                        output,
                        "\nidentity.{}.id={}\nidentity.{}.name={}",
                        index + 1,
                        identity_id_or_redacted(&entry.id),
                        index + 1,
                        display_or_redacted(&entry.name, 80)
                    )
                    .expect("writing to a string");
                }
            }
        }
        for warning in self.warnings.iter().take(MAX_WARNINGS) {
            write!(output, "\nwarning={}", warning_or_redacted(warning))
                .expect("writing to a string");
        }
        if let Some(error) = &self.error {
            write!(
                output,
                "\nreason={}\nmessage={}\nretryable=false",
                reason_or_redacted(error.code),
                message_or_redacted(error.message)
            )
            .expect("writing to a string");
        }
        output
    }

    fn data_json(&self) -> String {
        match &self.data {
            ResultData::Empty => "{}".to_string(),
            ResultData::InspectPath => {
                "{\"access\":\"read-only\",\"contents_read\":false}".to_string()
            }
            ResultData::Help => format!(
                "{{\"usage\":{},\"detail\":{}}}",
                json_string(CLI_USAGE),
                json_string(HELP_DETAIL)
            ),
            ResultData::Version => {
                format!("{{\"version\":{}}}", json_string(env!("CARGO_PKG_VERSION")))
            }
            ResultData::FileHash {
                sha256,
                byte_length,
                limit_bytes,
            } => format!(
                "{{\"sha256\":{},\"byte_length\":{},\"limit_bytes\":{}}}",
                json_string(digest_or_redacted(sha256)),
                byte_length,
                limit_bytes
            ),
            ResultData::Plan { digest } => format!(
                "{{\"digest\":{},\"execution_authorization\":\"none\",\"validation\":\"schema-only\"}}",
                json_string(digest_or_redacted(digest))
            ),
            ResultData::BatchPreview(preview) => {
                serde_json::to_string(&sanitized_batch_preview(preview))
                    .expect("batch preview serialization")
            }
            ResultData::PdfSignPreview(preview) => {
                serde_json::to_string(&sanitized_pdf_sign_preview(preview))
                    .expect("preview serialization")
            }
            ResultData::DocumentSignPreview(preview) => {
                serde_json::to_string(&sanitized_document_sign_preview(preview))
                    .expect("sign preview serialization")
            }
            ResultData::TimestampPreview(preview) => {
                serde_json::to_string(&sanitized_timestamp_preview(preview))
                    .expect("timestamp preview serialization")
            }
            ResultData::TimestampExecute(receipt) => {
                serde_json::to_string(&**receipt).expect("timestamp receipt serialization")
            }
            ResultData::BatchExecute(execution) => {
                serde_json::to_string(&**execution).expect("batch execution serialization")
            }
            ResultData::DocumentPreview(preview) => {
                serde_json::to_string(&sanitized_document_preview(preview))
                    .expect("document preview serialization")
            }
            ResultData::PdfParse {
                byte_length,
                limit_bytes,
            } => format!(
                "{{\"parseable\":true,\"byte_length\":{},\"limit_bytes\":{}}}",
                byte_length, limit_bytes
            ),
            ResultData::PdfInspect(inspect) => sanitized_inspect(inspect).to_string(),
            ResultData::PdfVerify(verify) => sanitized_verify(verify).to_string(),
            ResultData::CertExportPreview(preview, plan_written) => {
                serde_json::to_string(&serde_json::json!({
                    "preview": preview,
                    "plan_written": plan_written,
                    "certificate_written": false,
                }))
                .expect("preview serialization")
            }
            ResultData::CertExport {
                fingerprint,
                output,
                byte_length,
            } => serde_json::to_string(&serde_json::json!({
                "fingerprint": fingerprint,
                "output": output,
                "byte_length": byte_length,
                "public_only": true,
            }))
            .expect("export serialization"),
            ResultData::CertInspection(inspection) => {
                serde_json::to_string(inspection).expect("inspection serialization")
            }
            ResultData::CryptoEncryptPreview(preview) => {
                serde_json::to_string(preview).expect("crypto preview serialization")
            }
            ResultData::CryptoEncryptExecute {
                recipient_count,
                byte_length,
            } => format!("{{\"recipient_count\":{recipient_count},\"byte_length\":{byte_length}}}"),
            ResultData::CryptoDecryptPreview(preview) => {
                serde_json::to_string(preview).expect("decrypt preview serialization")
            }
            ResultData::CryptoDecryptExecute { byte_length } => {
                format!("{{\"byte_length\":{byte_length}}}")
            }
            ResultData::CryptoApprove {
                token,
                expires_epoch,
            } => {
                format!(
                    "{{\"token\":{},\"expires_epoch\":{expires_epoch}}}",
                    json_string(token)
                )
            }
            ResultData::TokenList(report) => {
                serde_json::to_string(report).expect("token serialization")
            }
            ResultData::TokenSelect(report) => {
                serde_json::to_string(report).expect("selection serialization")
            }
            ResultData::FormFill {
                fields_filled,
                persistent_write,
            } => serde_json::json!({
                "fields_filled": fields_filled,
                "persistent_write": persistent_write,
            })
            .to_string(),
            ResultData::FormPreview(preview) => {
                let mut clean = preview.clone();
                for entry in &mut clean.mappings {
                    entry.target = display_or_redacted(&entry.target, 140).to_string();
                    entry.value_ref = machine_or_redacted(&entry.value_ref).to_string();
                    entry.eligibility = machine_or_redacted(entry.eligibility);
                }
                clean.identity_ref = display_or_redacted(&clean.identity_ref, 80).to_string();
                serde_json::to_string(&clean).expect("preview serialization")
            }
            ResultData::FormInspection(inspection, sha256) => {
                let mut clean = inspection.clone();
                for field in &mut clean.fields {
                    field.name = display_or_redacted(&field.name, 80).to_string();
                    field.field_type = machine_or_redacted(&field.field_type).to_string();
                }
                format!(
                    "{{\"input_sha256\":{},\"inspection\":{}}}",
                    json_string(machine_or_redacted(sha256)),
                    serde_json::to_string(&clean).expect("inspection serialization")
                )
            }
            ResultData::DoctorRun(run) => {
                serde_json::to_string(&sanitized_run(run)).expect("run serialization")
            }
            ResultData::DoctorPreview(preview) => {
                serde_json::to_string(&sanitized_preview(preview)).expect("preview serialization")
            }
            ResultData::IdentityList(entries) => {
                let entries: Vec<String> = entries
                    .iter()
                    .take(256)
                    .map(|entry| {
                        format!(
                            "{{\"id\":{},\"name\":{}}}",
                            json_string(identity_id_or_redacted(&entry.id)),
                            json_string(display_or_redacted(&entry.name, 80))
                        )
                    })
                    .collect();
                format!("{{\"identities\":[{}]}}", entries.join(","))
            }
        }
    }
}

fn sanitized_document_preview(preview: &DocumentPreview) -> DocumentPreview {
    let mut clean = preview.clone();
    clean.sha256 = digest_or_redacted(&clean.sha256).to_string();
    clean.coordinate_space = machine_or_redacted(clean.coordinate_space);
    clean.rendering = machine_or_redacted(clean.rendering);
    clean.plan_status = machine_or_redacted(clean.plan_status);
    clean
}

fn write_document_preview(output: &mut String, preview: &DocumentPreview) {
    let preview = sanitized_document_preview(preview);
    let crop = serde_json::to_string(&preview.crop_box_millionths).expect("array serialization");
    let placement = preview
        .placement_rect_millionths
        .map(|rect| serde_json::to_string(&rect).expect("array serialization"))
        .unwrap_or_else(|| "none".to_string());
    write!(
        output,
        "\nsha256={}\npage={}\npage_count={}\ncrop_box_millionths={}\nrotate_degrees_clockwise={}\nuser_unit_millionths={}\ncoordinate_space={}\nplacement_rect_millionths={}\nrendering={}\nplan_status={}\npreview_not_signed={}\ntoken_access={}\nnetwork_access={}\npersistent_write={}",
        digest_or_redacted(&preview.sha256),
        preview.page,
        preview.page_count,
        crop,
        preview.rotate_degrees_clockwise,
        preview.user_unit_millionths,
        preview.coordinate_space,
        placement,
        preview.rendering,
        preview.plan_status,
        preview.preview_not_signed,
        preview.token_access,
        preview.network_access,
        preview.persistent_write
    )
    .expect("writing to a string");
}

fn sanitized_batch_preview(preview: &BatchPreview) -> BatchPreview {
    let mut clean = preview.clone();
    clean.batch_id = machine_or_redacted(&clean.batch_id).to_string();
    clean.manifest_sha256 = digest_or_redacted(&clean.manifest_sha256).to_string();
    clean.on_error = machine_or_redacted(&clean.on_error).to_string();
    clean.execution_authorization = machine_or_redacted(clean.execution_authorization);
    clean.read_scope = machine_or_redacted(clean.read_scope);
    clean.validation = machine_or_redacted(clean.validation);
    for item in &mut clean.items {
        item.certificate_sha256 = digest_or_redacted(&item.certificate_sha256).to_string();
        item.input_path = display_or_redacted(&item.input_path, MAX_DISPLAY_CHARS).to_string();
        item.input_sha256 = digest_or_redacted(&item.input_sha256).to_string();
        item.item_id = machine_or_redacted(&item.item_id).to_string();
        item.operation = machine_or_redacted(&item.operation).to_string();
        item.output_path = display_or_redacted(&item.output_path, MAX_DISPLAY_CHARS).to_string();
        item.profile = machine_or_redacted(&item.profile).to_string();
        item.readiness = machine_or_redacted(item.readiness);
    }
    clean
}

fn sanitized_document_sign_preview(preview: &DocumentSignPreview) -> DocumentSignPreview {
    let mut clean = preview.clone();
    clean.input_sha256 = digest_or_redacted(&clean.input_sha256).to_string();
    clean.plan_sha256 = digest_or_redacted(&clean.plan_sha256).to_string();
    clean.certificate_sha256 = digest_or_redacted(&clean.certificate_sha256).to_string();
    clean.output_identity =
        display_or_redacted(&clean.output_identity, MAX_DISPLAY_CHARS).to_string();
    clean.field_name = display_or_redacted(&clean.field_name, MAX_DISPLAY_CHARS).to_string();
    // The canonical plan is a machine artifact needed verbatim for execute;
    // it is schema-bounded (16 KiB) and carries no secrets — only the paths
    // and digests the caller already supplied.
    clean
}

fn sanitized_timestamp_preview(preview: &TimestampPreview) -> TimestampPreview {
    let mut clean = preview.clone();
    clean.input_sha256 = digest_or_redacted(&clean.input_sha256).to_string();
    clean.tsa_endpoint_host =
        display_or_redacted(&clean.tsa_endpoint_host, MAX_DISPLAY_CHARS).to_string();
    // The canonical plan is a machine artifact needed verbatim for execute;
    // it is schema-bounded (16 KiB) and carries no secrets — only the paths
    // and digests the caller already supplied.
    clean
}

fn sanitized_pdf_sign_preview(preview: &PdfSignPreview) -> PdfSignPreview {
    let mut clean = preview.clone();
    clean.input_sha256 = digest_or_redacted(&clean.input_sha256).to_string();
    clean.output_identity =
        display_or_redacted(&clean.output_identity, MAX_DISPLAY_CHARS).to_string();
    clean.certificate_sha256 = digest_or_redacted(&clean.certificate_sha256).to_string();
    clean
}

fn sanitized_inspect(inspect: &PdfInspectData) -> serde_json::Value {
    let fields = inspect.signature_fields.as_deref();
    let fields = fields.map(|fields| {
        serde_json::Value::Array(
            fields
                .iter()
                .take(MAX_OBJECTS)
                .map(safe_signature_field)
                .collect(),
        )
    });
    serde_json::json!({
        "sha256": digest_or_redacted(&inspect.sha256),
        "byte_length": inspect.byte_length,
        "limit_bytes": inspect.limit_bytes,
        "pdf_state": machine_or_redacted(inspect.pdf_state),
        "signature_state": machine_or_redacted(inspect.signature_state),
        "signature_fields": fields,
    })
}

fn sanitized_verify(verify: &PdfVerifyReport) -> serde_json::Value {
    let signatures: Vec<serde_json::Value> = verify
        .signatures
        .iter()
        .take(MAX_OBJECTS)
        .map(|signature| {
            let reasons: Vec<&str> = signature
                .reasons
                .iter()
                .take(MAX_WARNINGS)
                .map(|reason| machine_or_redacted(reason))
                .collect();
            serde_json::json!({
                "field": signature.field.as_deref().map(|name| display_or_redacted(name, MAX_DISPLAY_CHARS)),
                "integrity": machine_or_redacted(signature.integrity),
                "coverage": machine_or_redacted(signature.coverage),
                "later_modifications": machine_or_redacted(signature.later_modifications),
                "certificate_path": machine_or_redacted(signature.certificate_path),
                "revocation": machine_or_redacted(signature.revocation),
                "reasons": reasons,
            })
        })
        .collect();
    let endpoints: Vec<serde_json::Value> = verify
        .endpoints
        .iter()
        .take(MAX_OBJECTS)
        .map(|endpoint| {
            serde_json::json!({
                "kind": machine_or_redacted(endpoint.kind),
                "url": display_or_redacted(&endpoint.url, MAX_DISPLAY_CHARS),
                "policy": machine_or_redacted(endpoint.policy),
                "trust": "untrusted",
                // Honest contact semantics: true only when evidence bytes
                // were actually retrieved; failures and skips stay false
                // with detail carried by the retrieval outcome field.
                "contacted": endpoint.retrieval == Some("fetched"),
                "retrieval": endpoint.retrieval.map(machine_or_redacted),
            })
        })
        .collect();
    serde_json::json!({
        "sha256": digest_or_redacted(&verify.sha256),
        "byte_length": verify.byte_length,
        "document_integrity": machine_or_redacted(verify.document_integrity),
        "network_mode": if verify.online { "online" } else { "offline" },
        "endpoints": endpoints,
        "signatures": signatures,
    })
}

fn safe_signature_field(field: &SignatureFieldReport) -> serde_json::Value {
    serde_json::json!({
        "name": safe_text(field.name.as_deref()),
        "filled": field.filled,
        "byte_range": bounded_byte_range(field),
        "subfilter": safe_text(field.subfilter.as_deref()),
        "signing_time": safe_text(field.signing_time.as_deref()),
    })
}

fn safe_text(text: Option<&str>) -> Option<&str> {
    text.map(|text| display_or_redacted(text, MAX_DISPLAY_CHARS))
}

fn bounded_byte_range(field: &SignatureFieldReport) -> Option<&[u64]> {
    field
        .byte_range
        .as_deref()
        .filter(|range| range.len() <= MAX_BYTE_RANGE_VALUES)
}

fn sanitized_run(run: &DoctorRun) -> DoctorRun {
    let mut clean = run.clone();
    clean.network_mode = machine_or_redacted(clean.network_mode);
    clean.evaluation_time_utc = display_or_redacted(&clean.evaluation_time_utc, 64).to_string();
    for check in &mut clean.results {
        check.id = machine_or_redacted(&check.id).to_string();
        check.kind = machine_or_redacted(check.kind);
        check.status = machine_or_redacted(check.status);
        check.reason = machine_or_redacted(check.reason);
        check.next_step = display_or_redacted(check.next_step, MAX_DISPLAY_CHARS);
        check.observations = check
            .observations
            .iter()
            .take(8)
            .map(|o| display_or_redacted(o, MAX_DISPLAY_CHARS).to_string())
            .collect();
    }
    clean
}

fn sanitized_preview(preview: &DoctorPreview) -> DoctorPreview {
    let mut clean = preview.clone();
    clean.network_mode = machine_or_redacted(clean.network_mode);
    clean.network_authorization = machine_or_redacted(clean.network_authorization);
    for check in &mut clean.checks {
        check.id = machine_or_redacted(&check.id).to_string();
        check.kind = machine_or_redacted(check.kind);
        check.state = machine_or_redacted(check.state);
        check.readiness = machine_or_redacted(check.readiness);
        check.description = display_or_redacted(check.description, MAX_DISPLAY_CHARS);
        check.data_sent = display_or_redacted(check.data_sent, MAX_DISPLAY_CHARS);
        check.target = display_or_redacted(&check.target, MAX_DISPLAY_CHARS).to_string();
        check.side_effects = display_or_redacted(check.side_effects, MAX_DISPLAY_CHARS);
    }
    clean
}

fn identity_id_or_redacted(id: &str) -> &str {
    let valid = id.len() == 35
        && id.starts_with("id:")
        && id[3..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    if valid {
        id
    } else {
        crate::output_safety::REDACTED_MACHINE_TEXT
    }
}

fn json_array(values: &[&'static str]) -> String {
    let values: Vec<String> = values
        .iter()
        .take(MAX_WARNINGS)
        .map(|value| json_string(warning_or_redacted(value)))
        .collect();
    format!("[{}]", values.join(","))
}

fn json_string(text: &str) -> String {
    serde_json::to_string(text).expect("string serialization")
}
