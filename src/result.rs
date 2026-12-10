use std::fmt::Write;

use crate::{diagnostics::DoctorPreview, identity::IdentityEntry};

pub const SCHEMA_VERSION: &str = "1.0";
const CLI_USAGE: &str = "signet [--json] [--help | --version] | signet inspect-path [--json] PATH | signet file hash [--json] PATH | signet pdf parse-check [--json] PATH | signet identity list [--json] | signet identity setup [--json] | signet doctor preview [--offline] [--checks LIST] [--network-target URL]... [--json] | signet plan validate [EXPECTED_DIGEST] [--json] < PLAN | signet mcp serve --stdio";
const HELP_DETAIL: &str = "inspect-path opens a file read-only without reading its contents; file hash reports SHA-256 and byte length for bounded input bytes and is not PDF validation; pdf parse-check performs only bounded structural parsing; identity list reads only the public catalog; identity setup manages only catalog names; doctor preview lists proposed diagnostics without running them (checks: pkcs11-module, token-visibility, certificate-selection, clock, trust-source, output-directory); plan validate checks a reviewable plan without authorizing execution; mcp serve exposes static discovery only; signing, verification, vault fields and token links are not implemented yet";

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
    IdentityList(Vec<IdentityEntry>),
    Plan {
        canonical: Box<str>,
        digest: Box<str>,
    },
    PdfParse {
        byte_length: u64,
        limit_bytes: u64,
    },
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
        Self {
            operation,
            data: ResultData::Empty,
            warnings: &[],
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
                    json_string(error.code),
                    json_string(error.message)
                )
            },
        );
        format!(
            "{{\"schema_version\":{},\"operation\":{},\"status\":{},\"data\":{},\"warnings\":{},\"error\":{}}}",
            json_string(SCHEMA_VERSION),
            json_string(self.operation),
            json_string(self.status().as_str()),
            self.data_json(),
            json_array(self.warnings),
            error
        )
    }

    pub fn render_human(&self) -> String {
        let mut output = format!(
            "schema_version={SCHEMA_VERSION}\noperation={}\nstatus={}",
            self.operation,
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
                    "\nsha256={sha256}\nbyte_length={byte_length}\nlimit_bytes={limit_bytes}"
                )
                .expect("writing to a string");
            }
            ResultData::Plan { canonical, digest } => write!(
                output,
                "
validation=schema-only
execution_authorization=none
digest={digest}
canonical={canonical}"
            )
            .expect("writing to a string"),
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
            ResultData::DoctorPreview(preview) => {
                write!(
                    output,
                    "\nchecks_run={}\nnetwork_mode={}\nnetwork_contact={}\nnetwork_authorization={}\ntoken_access={}\ntoken_login={}\nbrowser_launch={}\npersistent_write={}",
                    preview.checks_run,
                    preview.network_mode,
                    preview.network_contact,
                    preview.network_authorization,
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
                        check.id,
                        check.kind,
                        check.state,
                        check.readiness,
                        check.description,
                        check.data_sent,
                        check.target,
                        check.side_effects
                    )
                    .expect("writing to a string");
                }
            }
            ResultData::IdentityList(entries) => {
                for (index, entry) in entries.iter().enumerate() {
                    write!(
                        output,
                        "\nidentity.{}.id={}\nidentity.{}.name={}",
                        index + 1,
                        entry.id,
                        index + 1,
                        entry.name
                    )
                    .expect("writing to a string");
                }
            }
        }
        for warning in self.warnings {
            write!(output, "\nwarning={warning}").expect("writing to a string");
        }
        if let Some(error) = &self.error {
            write!(
                output,
                "\nreason={}\nmessage={}\nretryable=false",
                error.code, error.message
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
                json_string(sha256),
                byte_length,
                limit_bytes
            ),
            ResultData::Plan { canonical, digest } => format!(
                "{{\"canonical\":{},\"digest\":{},\"execution_authorization\":\"none\",\"validation\":\"schema-only\"}}",
                canonical,
                json_string(digest.as_ref())
            ),
            ResultData::PdfParse {
                byte_length,
                limit_bytes,
            } => format!(
                "{{\"parseable\":true,\"byte_length\":{},\"limit_bytes\":{}}}",
                byte_length, limit_bytes
            ),
            ResultData::DoctorPreview(preview) => {
                serde_json::to_string(preview).expect("preview serialization")
            }
            ResultData::IdentityList(entries) => {
                let entries: Vec<String> = entries
                    .iter()
                    .map(|entry| serde_json::to_string(entry).expect("string serialization"))
                    .collect();
                format!("{{\"identities\":[{}]}}", entries.join(","))
            }
        }
    }
}

fn json_array(values: &[&str]) -> String {
    let values: Vec<String> = values.iter().map(|value| json_string(value)).collect();
    format!("[{}]", values.join(","))
}

fn json_string(text: &str) -> String {
    serde_json::to_string(text).expect("string serialization")
}
