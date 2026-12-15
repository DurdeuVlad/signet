use std::{
    env,
    ffi::{OsStr, OsString},
    io::{self, Read, Write},
    path::PathBuf,
    process::ExitCode,
};

use signet::{
    batch_preview::{
        BatchPreviewError, MAX_BATCH_MANIFEST_BYTES, preview_manifest as preview_batch_manifest,
    },
    diagnostics::{self, DEFAULT_CHECKS, LocalCheck, MAX_NETWORK_TARGETS, NetworkTarget},
    envelopes::{PDF_PARSE_WARNINGS, boundary_error, pdf_error},
    file_hash::{HashError, MAX_INPUT_BYTES, hash_path as hash_file_path},
    identity::{self, CatalogError},
    identity_ui,
    local_boundary::open_read_only,
    pdf_parse::parse_path as parse_pdf_file,
    pdf_preview::{DocumentPreviewError, preview_document},
    pdf_sign::parse_page,
    plan::{CanonicalPlan, MAX_PLAN_BYTES, PlanError, is_sha256_hex},
    result::{ErrorKind, ResultData, ResultEnvelope, SemanticError, Status},
    token::{self, TokenError},
};

const INSPECT_WARNINGS: &[&str] = &["physical-locality-and-os-network-unverified"];
const FILE_HASH_WARNINGS: &[&str] = &[
    "physical-locality-and-os-network-unverified",
    "pdf-validation-not-performed",
];
const IDENTITY_WARNINGS: &[&str] = &["catalog-hints-not-authorization"];
const TOKEN_WARNINGS: &[&str] = &[
    "fixture-backed-discovery-not-live-token",
    "certificate-metadata-not-trust-evidence",
    "key-capability-not-signing-proof",
];
const PLAN_WARNINGS: &[&str] = &["digest-not-authorization"];
const BATCH_PREVIEW_WARNINGS: &[&str] = &[
    "preview-not-a-signature-or-authorization",
    "source-certificate-and-token-not-accessed",
    "digest-not-authorization",
    "physical-locality-and-os-network-unverified",
];
const PDF_SIGN_PREVIEW_WARNINGS: &[&str] = &[
    "preview-not-a-signature-or-authorization",
    "source-certificate-and-token-not-accessed",
    "declared-page-geometry-not-pdf-verified",
    "rotation-cropbox-and-userunit-not-evaluated",
];
const DOCTOR_WARNINGS: &[&str] = &[
    "checks-proposed-not-run",
    "network-destinations-require-separate-authorization",
    "output-writability-test-requires-explicit-request",
    "diagnostic-preview-not-signing-or-trust-evidence",
];
const TIMESTAMP_PREVIEW_WARNINGS: &[&str] = &[
    "preview-not-a-signature-or-authorization",
    "offline-no-tsa-or-token-contacted",
    "profile-conformance-not-independently-verified",
    "entitlement-pricing-and-qualification-unknown",
];
const DOCUMENT_PREVIEW_WARNINGS: &[&str] = &[
    "physical-locality-and-os-network-unverified",
    "pdf-structure-only-not-validation",
    "signature-validation-and-trust-not-performed",
    "preview-not-a-signature-or-authorization",
];

enum Invocation {
    Help,
    Version,
    InspectPath(PathBuf),
    FileHash(PathBuf),
    IdentityList,
    IdentitySetup,
    TokenAuth,
    TokenList(Option<PathBuf>),
    TokenSelect {
        fixture: PathBuf,
        certificate: String,
        token: Option<String>,
    },
    TokenExport {
        fixture: PathBuf,
        certificate: String,
        output: PathBuf,
    },
    PlanValidate(Option<String>),
    CryptoEncryptPreview {
        input: PathBuf,
        recipients: Vec<PathBuf>,
    },
    CryptoEncryptExecute {
        input: PathBuf,
        recipients: Vec<PathBuf>,
        output: PathBuf,
    },
    CryptoDecryptPreview {
        input: PathBuf,
    },
    CryptoEncryptApprove {
        input: PathBuf,
        recipients: Vec<PathBuf>,
        output: PathBuf,
    },
    CryptoDecryptApprove {
        input: PathBuf,
        output: PathBuf,
    },
    CryptoDecryptExecute {
        input: PathBuf,
        output: PathBuf,
        store_pfx: Option<PathBuf>,
        pfx_password: Option<String>,
    },
    BatchPreview,
    BatchExecute {
        plan: PathBuf,
        authorize: Option<String>,
        fixture: Option<PathBuf>,
    },

    PdfSignPreview {
        path: PathBuf,
        output: String,
        certificate: String,
        page: Option<u32>,
        rect: Option<String>,
    },
    PdfSignExecute {
        plan: PathBuf,
        authorize: Option<String>,
        fixture: Option<PathBuf>,
    },
    TimestampPreview {
        path: PathBuf,
        output: Option<String>,
        profile: String,
        tsa_endpoint: String,
        authorized_tsas: Vec<String>,
    },
    TimestampExecute {
        plan: PathBuf,
        authorize: Option<String>,
    },
    TimestampApprove {
        plan: PathBuf,
    },
    DocumentPreview {
        path: PathBuf,
        page: u32,
        rect: Option<String>,
        preview_out: Option<PathBuf>,
    },
    PdfParse(PathBuf),
    PdfInspect(PathBuf),
    PdfVerifyIntegrity(PathBuf, Vec<PathBuf>, Vec<PathBuf>, Vec<PathBuf>, bool),
    McpServe,
    DoctorPreview {
        checks: Vec<LocalCheck>,
        targets: Vec<NetworkTarget>,
    },
    DoctorRun {
        checks: Vec<LocalCheck>,
    },
    FormInspect(PathBuf),
    CertInspect {
        fixture: Option<PathBuf>,
        fingerprint: Option<String>,
    },
    CertExportPreview {
        fixture: PathBuf,
        fingerprint: String,
        output: PathBuf,
        plan_out: Option<PathBuf>,
    },
    CertExport {
        plan: PathBuf,
    },
    CertExportApprove {
        fixture: PathBuf,
        fingerprint: String,
        output: PathBuf,
    },
    FormPreview {
        input: PathBuf,
        mapping: PathBuf,
        plan_out: Option<PathBuf>,
    },
    FormFill {
        plan: PathBuf,
        input: PathBuf,
        output: PathBuf,
    },
    FormFillApprove {
        plan: PathBuf,
        input: PathBuf,
        output: PathBuf,
    },
}

fn main() -> ExitCode {
    let mut args = env::args_os();
    let _program = args.next();
    match parse_args(args.collect()) {
        Ok((invocation, json)) => match invocation {
            Invocation::Help => emit(ResultEnvelope::success("help", ResultData::Help, &[]), json),
            Invocation::Version => emit(
                ResultEnvelope::success("version", ResultData::Version, &[]),
                json,
            ),
            Invocation::InspectPath(path) => inspect_path(path, json),
            Invocation::FileHash(path) => hash_path(path, json),
            Invocation::IdentityList => identity_list(json),
            Invocation::IdentitySetup => identity_setup(json),
            Invocation::TokenAuth => token_auth(json),
            Invocation::TokenList(path) => token_list(path, json),
            Invocation::TokenSelect {
                fixture,
                certificate,
                token,
            } => token_select(fixture, certificate, token, json),
            Invocation::TokenExport {
                fixture,
                certificate,
                output,
            } => token_export(fixture, certificate, output, json),
            Invocation::PlanValidate(expected) => validate_plan(expected, json),
            Invocation::BatchPreview => batch_preview(json),
            Invocation::BatchExecute {
                plan,
                authorize,
                fixture,
            } => batch_execute_verb(plan, authorize, fixture, json),
            Invocation::CryptoEncryptPreview { input, recipients } => {
                crypto_encrypt_preview(input, recipients, json)
            }
            Invocation::CryptoEncryptExecute {
                input,
                recipients,
                output,
            } => crypto_encrypt_execute(input, recipients, output, json),
            Invocation::CryptoDecryptPreview { input } => crypto_decrypt_preview(input, json),
            Invocation::CryptoEncryptApprove {
                input,
                recipients,
                output,
            } => crypto_encrypt_approve(input, recipients, output, json),
            Invocation::CryptoDecryptApprove { input, output } => {
                crypto_decrypt_approve(input, output, json)
            }
            Invocation::CryptoDecryptExecute {
                input,
                output,
                store_pfx,
                pfx_password,
            } => crypto_decrypt_execute(input, output, store_pfx, pfx_password, json),
            Invocation::PdfSignPreview {
                path,
                output,
                certificate,
                page,
                rect,
            } => pdf_sign_preview(path, output, certificate, page, rect, json),
            Invocation::PdfSignExecute {
                plan,
                authorize,
                fixture,
            } => pdf_sign_execute(plan, authorize, fixture, json),
            Invocation::TimestampPreview {
                path,
                output,
                profile,
                tsa_endpoint,
                authorized_tsas,
            } => timestamp_preview(path, output, profile, tsa_endpoint, authorized_tsas, json),
            Invocation::TimestampExecute { plan, authorize } => {
                timestamp_execute_verb(plan, authorize, json)
            }
            Invocation::TimestampApprove { plan } => timestamp_approve_verb(plan, json),
            Invocation::DocumentPreview {
                path,
                page,
                rect,
                preview_out,
            } => document_preview(path, page, rect, preview_out, json),
            Invocation::PdfParse(path) => parse_pdf_path(path, json),
            Invocation::PdfInspect(path) => inspect_pdf_path(path, json),
            Invocation::PdfVerifyIntegrity(path, anchors, crls, ocsps, online) => {
                verify_pdf_path(path, anchors, crls, ocsps, online, json)
            }
            Invocation::FormInspect(path) => form_inspect(path, json),
            Invocation::CertInspect {
                fixture,
                fingerprint,
            } => cert_inspect(fixture, fingerprint, json),
            Invocation::CertExportPreview {
                fixture,
                fingerprint,
                output,
                plan_out,
            } => cert_export_preview(fixture, fingerprint, output, plan_out, json),
            Invocation::CertExport { plan } => cert_export(plan, json),
            Invocation::CertExportApprove {
                fixture,
                fingerprint,
                output,
            } => cert_export_approve(fixture, fingerprint, output, json),
            Invocation::FormPreview {
                input,
                mapping,
                plan_out,
            } => form_preview(input, mapping, plan_out, json),
            Invocation::FormFill {
                plan,
                input,
                output,
            } => form_fill(plan, input, output, json),
            Invocation::FormFillApprove {
                plan,
                input,
                output,
            } => form_fill_approve(plan, input, output, json),
            Invocation::McpServe => mcp_serve(),
            Invocation::DoctorRun { checks } => emit(
                ResultEnvelope::success(
                    "doctor-run",
                    ResultData::DoctorRun(Box::new(diagnostics::run(&checks))),
                    DOCTOR_WARNINGS,
                ),
                json,
            ),
            Invocation::DoctorPreview { checks, targets } => emit(
                ResultEnvelope::success(
                    "doctor-preview",
                    ResultData::DoctorPreview(Box::new(diagnostics::preview(&checks, targets))),
                    DOCTOR_WARNINGS,
                ),
                json,
            ),
        },
        Err(boxed) => emit(boxed.0, boxed.1),
    }
}

fn parse_args(args: Vec<OsString>) -> Result<(Invocation, bool), Box<(ResultEnvelope, bool)>> {
    let json_count = args
        .iter()
        .filter(|arg| arg.as_os_str() == OsStr::new("--json"))
        .count();
    let json = json_count > 0;
    let invalid = |operation: &'static str| {
        Box::new((
            ResultEnvelope::failure(
                operation,
                SemanticError::new(
                    ErrorKind::InvalidInput,
                    "invalid-arguments",
                    "Unsupported command line.",
                ),
            ),
            json,
        ))
    };
    if json_count > 1 {
        return Err(invalid("cli"));
    }

    let mut anchors: Vec<PathBuf> = Vec::new();
    let mut crls: Vec<PathBuf> = Vec::new();
    let mut ocsps: Vec<PathBuf> = Vec::new();
    let mut online = false;
    let mut positional: Vec<OsString> = Vec::new();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        if arg == OsStr::new("--json") {
            continue;
        }
        if arg == OsStr::new("--trust-anchor") {
            match args.next() {
                Some(path) if !path.to_string_lossy().starts_with('-') => {
                    anchors.push(PathBuf::from(path))
                }
                _ => return Err(invalid("pdf-verify-integrity")),
            }
            continue;
        }
        if arg == OsStr::new("--crl") {
            match args.next() {
                Some(path) if !path.to_string_lossy().starts_with('-') => {
                    crls.push(PathBuf::from(path))
                }
                _ => return Err(invalid("pdf-verify-integrity")),
            }
            continue;
        }
        if arg == OsStr::new("--ocsp") {
            match args.next() {
                Some(path) if !path.to_string_lossy().starts_with('-') => {
                    ocsps.push(PathBuf::from(path))
                }
                _ => return Err(invalid("pdf-verify-integrity")),
            }
            continue;
        }
        // Verify-specific bare flag: consume only in pdf verify-integrity
        // context so other commands reject it as an invalid argument.
        if arg == OsStr::new("--online")
            && positional.first().map(|a| a.as_os_str()) == Some(OsStr::new("pdf"))
            && positional.get(1).map(|a| a.as_os_str()) == Some(OsStr::new("verify-integrity"))
        {
            online = true;
            continue;
        }
        positional.push(arg);
    }
    let first = positional.first().map(|arg| arg.as_os_str());
    let inspect = first == Some(OsStr::new("inspect-path"));
    let file = first == Some(OsStr::new("file"));
    let pdf = first == Some(OsStr::new("pdf"));
    let pdf_sign = first == Some(OsStr::new("pdf-sign"));
    let batch = first == Some(OsStr::new("batch"));
    let document = first == Some(OsStr::new("document"));
    let subcommand = positional.get(1).map(|arg| arg.as_os_str());
    let pdf_inspect = pdf && subcommand == Some(OsStr::new("inspect"));
    let document_preview_command = document && subcommand == Some(OsStr::new("preview"));
    let pdf_verify = pdf && subcommand == Some(OsStr::new("verify-integrity"));
    let batch_preview_command = batch && subcommand == Some(OsStr::new("preview"));
    let token_list = first == Some(OsStr::new("token")) && subcommand == Some(OsStr::new("list"));
    let doctor = first == Some(OsStr::new("doctor"));
    let crypto = first == Some(OsStr::new("crypto"));
    let crypto_encrypt_preview = crypto && subcommand == Some(OsStr::new("encrypt-preview"));
    let crypto_encrypt_execute = crypto && subcommand == Some(OsStr::new("encrypt-execute"));
    let crypto_decrypt_preview = crypto && subcommand == Some(OsStr::new("decrypt-preview"));
    let crypto_decrypt_execute = crypto && subcommand == Some(OsStr::new("decrypt-execute"));
    let crypto_encrypt_approve = crypto && subcommand == Some(OsStr::new("encrypt-approve"));
    let crypto_decrypt_approve = crypto && subcommand == Some(OsStr::new("decrypt-approve"));
    let plan_validate = positional.len() >= 2
        && first == Some(OsStr::new("plan"))
        && positional[1].as_os_str() == OsStr::new("validate");
    let operation = if inspect {
        "inspect-path"
    } else if file {
        "file-hash"
    } else if pdf_inspect {
        "pdf-inspect"
    } else if pdf_verify {
        "pdf-verify-integrity"
    } else if pdf {
        "pdf-parse-check"
    } else if pdf_sign {
        "pdf-sign-preview"
    } else if batch_preview_command {
        "batch-preview"
    } else if crypto_encrypt_preview {
        "crypto-encrypt-preview"
    } else if crypto_encrypt_execute {
        "crypto-encrypt-execute"
    } else if crypto_decrypt_preview {
        "crypto-decrypt-preview"
    } else if crypto_decrypt_execute {
        "crypto-decrypt-execute"
    } else if crypto_encrypt_approve {
        "crypto-encrypt-approve"
    } else if crypto_decrypt_approve {
        "crypto-decrypt-approve"
    } else if document_preview_command {
        "document-preview"
    } else if token_list {
        "token-list"
    } else if doctor && positional.get(1).map(|p| p.as_os_str()) == Some(OsStr::new("run")) {
        "doctor-run"
    } else if doctor {
        "doctor-preview"
    } else if plan_validate {
        "plan-validate"
    } else {
        "cli"
    };
    let one = positional.len() == 1;
    if positional.is_empty()
        || (one && (first == Some(OsStr::new("--help")) || first == Some(OsStr::new("-h"))))
    {
        return Ok((Invocation::Help, json));
    }
    if one && (first == Some(OsStr::new("--version")) || first == Some(OsStr::new("-V"))) {
        return Ok((Invocation::Version, json));
    }
    if positional.len() == 2 && inspect && !positional[1].to_string_lossy().starts_with('-') {
        return Ok((
            Invocation::InspectPath(PathBuf::from(positional[1].as_os_str())),
            json,
        ));
    }
    if positional.len() == 3 && !positional[2].to_string_lossy().starts_with('-') {
        let path = PathBuf::from(positional[2].as_os_str());
        if file && subcommand == Some(OsStr::new("hash")) {
            return Ok((Invocation::FileHash(path), json));
        }
        if pdf && subcommand == Some(OsStr::new("parse-check")) {
            return Ok((Invocation::PdfParse(path), json));
        }
        if pdf_inspect {
            return Ok((Invocation::PdfInspect(path), json));
        }
        if pdf_verify {
            return Ok((
                Invocation::PdfVerifyIntegrity(
                    path,
                    anchors.clone(),
                    crls.clone(),
                    ocsps.clone(),
                    online,
                ),
                json,
            ));
        }
    }
    if positional.len() == 2 && batch_preview_command {
        return Ok((Invocation::BatchPreview, json));
    }
    if batch && subcommand == Some(OsStr::new("execute")) {
        return parse_batch_execute(&positional[2..])
            .map(|invocation| (invocation, json))
            .ok_or_else(|| invalid("batch-execute"));
    }
    if crypto_encrypt_preview || crypto_encrypt_execute || crypto_encrypt_approve {
        let operation = if crypto_encrypt_execute {
            "crypto-encrypt-execute"
        } else if crypto_encrypt_approve {
            "crypto-encrypt-approve"
        } else {
            "crypto-encrypt-preview"
        };
        return parse_crypto_encrypt(
            &positional[2..],
            crypto_encrypt_execute || crypto_encrypt_approve,
        )
        .map(|invocation| {
            if crypto_encrypt_approve {
                if let Invocation::CryptoEncryptExecute {
                    input,
                    recipients,
                    output,
                } = invocation
                {
                    (
                        Invocation::CryptoEncryptApprove {
                            input,
                            recipients,
                            output,
                        },
                        json,
                    )
                } else {
                    unreachable!("execute parse produces execute shape")
                }
            } else {
                (invocation, json)
            }
        })
        .ok_or_else(|| invalid(operation));
    }
    if crypto_decrypt_preview || crypto_decrypt_execute || crypto_decrypt_approve {
        let operation = if crypto_decrypt_execute {
            "crypto-decrypt-execute"
        } else if crypto_decrypt_approve {
            "crypto-decrypt-approve"
        } else {
            "crypto-decrypt-preview"
        };
        return parse_crypto_decrypt(
            &positional[2..],
            crypto_decrypt_execute || crypto_decrypt_approve,
        )
        .and_then(|invocation| {
            if crypto_decrypt_approve {
                if let Invocation::CryptoDecryptExecute {
                    input,
                    output,
                    store_pfx,
                    pfx_password,
                } = invocation
                {
                    // Approval binds the production pathway only: a
                    // fixture pathway in the request is invalid input,
                    // never silently dropped into a different operation.
                    if store_pfx.is_some() || pfx_password.is_some() {
                        return None;
                    }
                    Some((Invocation::CryptoDecryptApprove { input, output }, json))
                } else {
                    unreachable!("execute parse produces execute shape")
                }
            } else {
                Some((invocation, json))
            }
        })
        .ok_or_else(|| invalid(operation));
    }
    if document_preview_command {
        return parse_document_preview(&positional[2..])
            .map(|invocation| (invocation, json))
            .ok_or_else(|| invalid("document-preview"));
    }
    if pdf_sign && positional[1].as_os_str() == OsStr::new("preview") {
        return parse_pdf_sign_preview(&positional[2..])
            .map(|invocation| (invocation, json))
            .ok_or_else(|| invalid("pdf-sign-preview"));
    }
    if pdf_sign && positional[1].as_os_str() == OsStr::new("execute") {
        return parse_pdf_sign_execute(&positional[2..])
            .map(|invocation| (invocation, json))
            .ok_or_else(|| invalid("pdf-sign-execute"));
    }
    if first == Some(OsStr::new("timestamp")) && subcommand == Some(OsStr::new("preview")) {
        return parse_timestamp_preview(&positional[2..])
            .map(|invocation| (invocation, json))
            .ok_or_else(|| invalid("timestamp-preview"));
    }
    if first == Some(OsStr::new("timestamp")) && subcommand == Some(OsStr::new("execute")) {
        return parse_timestamp_execute(&positional[2..])
            .map(|invocation| (invocation, json))
            .ok_or_else(|| invalid("timestamp-execute"));
    }
    if first == Some(OsStr::new("timestamp")) && subcommand == Some(OsStr::new("approve")) {
        return parse_timestamp_approve(&positional[2..])
            .map(|invocation| (invocation, json))
            .ok_or_else(|| invalid("timestamp-approve"));
    }
    let token_select =
        first == Some(OsStr::new("token")) && subcommand == Some(OsStr::new("select"));
    if token_select {
        return parse_token_select(&positional[2..])
            .map(|invocation| (invocation, json))
            .ok_or_else(|| invalid("token-select"));
    }
    let token_export =
        first == Some(OsStr::new("token")) && subcommand == Some(OsStr::new("export-certificate"));
    if token_export {
        return parse_token_export(&positional[2..])
            .map(|invocation| (invocation, json))
            .ok_or_else(|| invalid("token-export"));
    }
    if token_list {
        if positional.len() == 2 {
            return Ok((Invocation::TokenList(None), json));
        }
        if positional.len() == 4
            && positional[2].as_os_str() == OsStr::new("--fixture")
            && !positional[3].to_string_lossy().starts_with('-')
        {
            return Ok((
                Invocation::TokenList(Some(PathBuf::from(positional[3].as_os_str()))),
                json,
            ));
        }
        return Err(invalid(operation));
    }
    if positional.len() == 1 && first == Some(OsStr::new("auth")) {
        return Ok((Invocation::TokenAuth, json));
    }
    if positional.len() == 2 && first == Some(OsStr::new("identity")) {
        return match positional[1].as_os_str() {
            command if command == OsStr::new("list") => Ok((Invocation::IdentityList, json)),
            command if command == OsStr::new("setup") => Ok((Invocation::IdentitySetup, json)),
            _ => Err(invalid(operation)),
        };
    }
    if positional.len() >= 2 && doctor && positional[1].as_os_str() == OsStr::new("run") {
        return parse_doctor_run(&positional[2..])
            .map(|invocation| (invocation, json))
            .ok_or_else(|| invalid("doctor-run"));
    }
    if positional.len() >= 2
        && first == Some(OsStr::new("cert"))
        && positional[1].as_os_str() == OsStr::new("export-preview")
    {
        return parse_cert_export_preview(&positional[2..])
            .map(|invocation| (invocation, json))
            .ok_or_else(|| invalid("cert-export-preview"));
    }
    if positional.len() >= 2
        && first == Some(OsStr::new("cert"))
        && positional[1].as_os_str() == OsStr::new("export-approve")
    {
        return parse_cert_export_approve(&positional[2..])
            .map(|invocation| (invocation, json))
            .ok_or_else(|| invalid("cert-export-approve"));
    }
    if positional.len() == 4
        && first == Some(OsStr::new("cert"))
        && positional[1].as_os_str() == OsStr::new("export")
        && positional[2].as_os_str() == OsStr::new("--plan")
    {
        return Ok((
            Invocation::CertExport {
                plan: PathBuf::from(positional[3].as_os_str()),
            },
            json,
        ));
    }
    if positional.len() >= 2
        && first == Some(OsStr::new("cert"))
        && positional[1].as_os_str() == OsStr::new("inspect")
    {
        return parse_cert_inspect(&positional[2..])
            .map(|invocation| (invocation, json))
            .ok_or_else(|| invalid("cert-inspect"));
    }
    if positional.len() >= 2
        && first == Some(OsStr::new("form"))
        && positional[1].as_os_str() == OsStr::new("preview")
    {
        return parse_form_preview(&positional[2..])
            .map(|invocation| (invocation, json))
            .ok_or_else(|| invalid("form-preview"));
    }
    if positional.len() >= 2
        && first == Some(OsStr::new("form"))
        && positional[1].as_os_str() == OsStr::new("fill-approve")
    {
        return parse_form_fill(&positional[2..])
            .map(|invocation| match invocation {
                Invocation::FormFill {
                    plan,
                    input,
                    output,
                } => Invocation::FormFillApprove {
                    plan,
                    input,
                    output,
                },
                other => other,
            })
            .map(|invocation| (invocation, json))
            .ok_or_else(|| invalid("form-fill-approve"));
    }
    if positional.len() >= 2
        && first == Some(OsStr::new("form"))
        && positional[1].as_os_str() == OsStr::new("fill")
    {
        return parse_form_fill(&positional[2..])
            .map(|invocation| (invocation, json))
            .ok_or_else(|| invalid("form-fill"));
    }
    if positional.len() == 3
        && first == Some(OsStr::new("form"))
        && positional[1].as_os_str() == OsStr::new("inspect")
        && !positional[2].to_string_lossy().starts_with('-')
    {
        return Ok((
            Invocation::FormInspect(PathBuf::from(positional[2].as_os_str())),
            json,
        ));
    }
    if positional.len() >= 2 && doctor && positional[1].as_os_str() == OsStr::new("preview") {
        return parse_doctor_preview(&positional[2..])
            .map(|invocation| (invocation, json))
            .ok_or_else(|| invalid("doctor-preview"));
    }
    if positional.len() == 3
        && first == Some(OsStr::new("mcp"))
        && positional[1].as_os_str() == OsStr::new("serve")
        && positional[2].as_os_str() == OsStr::new("--stdio")
    {
        return Ok((Invocation::McpServe, json));
    }
    if plan_validate {
        let expected = if positional.len() == 3 {
            Some(positional[2].to_string_lossy().into_owned())
        } else {
            None
        };
        let valid = positional.len() == 2
            || (positional.len() == 3 && expected.as_deref().is_some_and(is_sha256_hex));
        if valid {
            return Ok((Invocation::PlanValidate(expected), json));
        }
    }
    Err(invalid(operation))
}

fn parse_token_export(args: &[OsString]) -> Option<Invocation> {
    let mut fixture = None;
    let mut certificate = None;
    let mut output = None;
    let mut index = 0;
    while index < args.len() {
        let flag = args[index].as_os_str();
        let value = args.get(index + 1)?;
        if value.to_string_lossy().starts_with('-') {
            return None;
        }
        let text = value.to_str()?;
        if flag == OsStr::new("--fixture") && fixture.is_none() {
            fixture = Some(PathBuf::from(value));
        } else if flag == OsStr::new("--certificate") && certificate.is_none() {
            certificate = Some(text.to_string());
        } else if flag == OsStr::new("--output") && output.is_none() {
            output = Some(PathBuf::from(value));
        } else {
            return None;
        }
        index += 2;
    }
    Some(Invocation::TokenExport {
        fixture: fixture?,
        certificate: certificate?,
        output: output?,
    })
}

fn parse_token_select(args: &[OsString]) -> Option<Invocation> {
    let mut fixture = None;
    let mut certificate = None;
    let mut token = None;
    let mut index = 0;
    while index < args.len() {
        let flag = args[index].as_os_str();
        let value = args.get(index + 1)?;
        if value.to_string_lossy().starts_with('-') {
            return None;
        }
        let text = value.to_str()?;
        if flag == OsStr::new("--fixture") && fixture.is_none() {
            fixture = Some(PathBuf::from(value));
        } else if flag == OsStr::new("--certificate") && certificate.is_none() {
            certificate = Some(text.to_string());
        } else if flag == OsStr::new("--token") && token.is_none() {
            token = Some(text.to_string());
        } else {
            return None;
        }
        index += 2;
    }
    Some(Invocation::TokenSelect {
        fixture: fixture?,
        certificate: certificate?,
        token,
    })
}

fn parse_pdf_sign_execute(args: &[OsString]) -> Option<Invocation> {
    let mut plan = None;
    let mut authorize = None;
    let mut fixture = None;
    let mut index = 0;
    while index < args.len() {
        let flag = args[index].as_os_str();
        let value = args.get(index + 1)?;
        if value.to_string_lossy().starts_with('-') {
            return None;
        }
        let text = value.to_str()?;
        let target = if flag == OsStr::new("--plan") && plan.is_none() {
            &mut plan
        } else if flag == OsStr::new("--authorize") && authorize.is_none() {
            &mut authorize
        } else if flag == OsStr::new("--fixture") && fixture.is_none() {
            fixture = Some(PathBuf::from(text));
            index += 2;
            continue;
        } else {
            return None;
        };
        *target = Some(text.to_string());
        index += 2;
    }
    Some(Invocation::PdfSignExecute {
        plan: PathBuf::from(plan?),
        authorize,
        fixture,
    })
}

fn parse_crypto_decrypt(args: &[OsString], execute: bool) -> Option<Invocation> {
    let input = args.first()?;
    if input.to_string_lossy().starts_with('-') {
        return None;
    }
    if !execute {
        if args.len() != 1 {
            return None;
        }
        return Some(Invocation::CryptoDecryptPreview {
            input: PathBuf::from(input),
        });
    }
    let mut output = None;
    let mut store_pfx = None;
    let mut pfx_password = None;
    let mut index = 1;
    while index < args.len() {
        let flag = args[index].as_os_str();
        let value = args.get(index + 1)?;
        if value.to_string_lossy().starts_with('-') {
            return None;
        }
        let target = if flag == OsStr::new("--output") && output.is_none() {
            &mut output
        } else if flag == OsStr::new("--store-pfx") && store_pfx.is_none() {
            &mut store_pfx
        } else if flag == OsStr::new("--pfx-password") && pfx_password.is_none() {
            &mut pfx_password
        } else {
            return None;
        };
        *target = Some(value.to_string_lossy().into_owned());
        index += 2;
    }
    // The fixture pathway is complete or absent — a PFX without its
    // password (or the reverse) is invalid input, never a partial guess.
    if store_pfx.is_some() != pfx_password.is_some() {
        return None;
    }
    Some(Invocation::CryptoDecryptExecute {
        input: PathBuf::from(input),
        output: PathBuf::from(output?),
        store_pfx: store_pfx.map(PathBuf::from),
        pfx_password,
    })
}

fn parse_crypto_encrypt(args: &[OsString], execute: bool) -> Option<Invocation> {
    let input = args.first()?;
    if input.to_string_lossy().starts_with('-') {
        return None;
    }
    let mut recipients: Vec<PathBuf> = Vec::new();
    let mut output = None;
    let mut index = 1;
    while index < args.len() {
        let flag = args[index].as_os_str();
        let value = args.get(index + 1)?;
        if value.to_string_lossy().starts_with('-') {
            return None;
        }
        if flag == OsStr::new("--recipient") {
            recipients.push(PathBuf::from(value));
        } else if execute && flag == OsStr::new("--output") && output.is_none() {
            output = Some(PathBuf::from(value));
        } else {
            return None;
        }
        index += 2;
    }
    if recipients.is_empty() {
        return None;
    }
    let input = PathBuf::from(input);
    if execute {
        Some(Invocation::CryptoEncryptExecute {
            input,
            recipients,
            output: output?,
        })
    } else {
        Some(Invocation::CryptoEncryptPreview { input, recipients })
    }
}

fn parse_batch_execute(args: &[OsString]) -> Option<Invocation> {
    // The manifest file plus the independent authorization digest —
    // the human copies the digest batch preview displayed, proving
    // inspection. No digest, no execution: a file cannot prove anyone
    // read it.
    // Flag pairs in any order: --plan required, --authorize and
    // --fixture each at most once. The fixture is mandatory at the
    // service layer — synthetic execution is fixture-backed or it does
    // not happen, exactly the sign-execute discipline.
    if args.is_empty() || !args.len().is_multiple_of(2) {
        return None;
    }
    let mut plan = None;
    let mut authorize = None;
    let mut fixture = None;
    let mut index = 0;
    while index < args.len() {
        let flag = args[index].to_str()?;
        let value = args[index + 1].to_str()?;
        if value.starts_with('-') {
            return None;
        }
        match flag {
            "--plan" if plan.is_none() => plan = Some(PathBuf::from(value)),
            "--authorize" if authorize.is_none() => authorize = Some(value.to_string()),
            "--fixture" if fixture.is_none() => fixture = Some(PathBuf::from(value)),
            _ => return None,
        }
        index += 2;
    }
    Some(Invocation::BatchExecute {
        plan: plan?,
        authorize,
        fixture,
    })
}

fn parse_timestamp_execute(args: &[OsString]) -> Option<Invocation> {
    // The plan file plus the independent authorization digest — the
    // human copies the digest the preview displayed into this
    // invocation, proving inspection; the plan file alone can never
    // prove anyone read it.
    if args.len() == 4
        && args[0].as_os_str() == OsStr::new("--plan")
        && args[2].as_os_str() == OsStr::new("--authorize")
    {
        return Some(Invocation::TimestampExecute {
            plan: PathBuf::from(&args[1]),
            authorize: Some(args[3].to_string_lossy().into_owned()),
        });
    }
    if args.len() == 2 && args[0].as_os_str() == OsStr::new("--plan") {
        return Some(Invocation::TimestampExecute {
            plan: PathBuf::from(&args[1]),
            authorize: None,
        });
    }
    None
}

fn parse_timestamp_approve(args: &[OsString]) -> Option<Invocation> {
    if args.len() == 2 && args[0].as_os_str() == OsStr::new("--plan") {
        return Some(Invocation::TimestampApprove {
            plan: PathBuf::from(&args[1]),
        });
    }
    None
}

fn parse_timestamp_preview(args: &[OsString]) -> Option<Invocation> {
    // INPUT --profile P --tsa URL [--output O] — flag pairs in any order,
    // each at most once; profile and tsa are mandatory.
    if args.is_empty() || args.len().is_multiple_of(2) {
        return None;
    }
    let input = args.first()?;
    if input.to_string_lossy().starts_with('-') {
        return None;
    }
    let mut output = None;
    let mut profile = None;
    let mut tsa = None;
    let mut authorized_tsas = Vec::new();
    let mut index = 1;
    while index < args.len() {
        if index + 1 >= args.len() {
            return None;
        }
        let flag = args[index].to_str()?;
        let value = args[index + 1].to_str()?;
        if value.starts_with('-') {
            return None;
        }
        match flag {
            "--output" if output.is_none() => output = Some(value.to_string()),
            "--profile" if profile.is_none() => profile = Some(value.to_string()),
            "--tsa" if tsa.is_none() => tsa = Some(value.to_string()),
            // Repeatable by design: the authorization SET is the
            // parameter, not a single value.
            "--authorize-tsa" => authorized_tsas.push(value.to_string()),
            _ => return None,
        }
        index += 2;
    }
    Some(Invocation::TimestampPreview {
        path: PathBuf::from(input.as_os_str()),
        output,
        profile: profile?,
        tsa_endpoint: tsa?,
        authorized_tsas,
    })
}

fn parse_pdf_sign_preview(args: &[OsString]) -> Option<Invocation> {
    let input = args.first()?;
    if input.to_string_lossy().starts_with('-') {
        return None;
    }
    let mut output = None;
    let mut certificate = None;
    let mut page = None;
    let mut rect = None;
    let mut index = 1;
    while index < args.len() {
        let flag = args[index].as_os_str();
        let value = args.get(index + 1)?;
        if value.to_string_lossy().starts_with('-') {
            return None;
        }
        let text = value.to_str()?;
        let target = if flag == OsStr::new("--output") && output.is_none() {
            &mut output
        } else if flag == OsStr::new("--certificate") && certificate.is_none() {
            &mut certificate
        } else if flag == OsStr::new("--page") && page.is_none() {
            page = Some(parse_page(text)?);
            index += 2;
            continue;
        } else if flag == OsStr::new("--rect") && rect.is_none() {
            &mut rect
        } else {
            return None;
        };
        *target = Some(text.to_string());
        index += 2;
    }
    Some(Invocation::PdfSignPreview {
        path: PathBuf::from(input),
        output: output?,
        certificate: certificate?,
        page,
        rect,
    })
}

fn parse_document_preview(args: &[OsString]) -> Option<Invocation> {
    // input --page N [--rect X,Y,W,H] [--preview-out PATH] — flag pairs in
    // any order after the mandatory page, each at most once.
    if args.len() < 3 || args.len().is_multiple_of(2) || args[1] != "--page" {
        return None;
    }
    let input = args.first()?;
    if input.to_string_lossy().starts_with('-') {
        return None;
    }
    let page = parse_page(args[2].to_str()?)?;
    let mut rect = None;
    let mut preview_out = None;
    let mut index = 3;
    while index + 1 < args.len() + 1 && index < args.len() {
        if index + 1 >= args.len() {
            return None;
        }
        let flag = args[index].to_str()?;
        let value = args[index + 1].to_str()?;
        if value.starts_with('-') {
            return None;
        }
        match flag {
            "--rect" if rect.is_none() => rect = Some(value.to_string()),
            "--preview-out" if preview_out.is_none() => {
                preview_out = Some(PathBuf::from(value));
            }
            _ => return None,
        }
        index += 2;
    }
    if index != args.len() {
        return None;
    }
    Some(Invocation::DocumentPreview {
        path: PathBuf::from(input),
        page,
        rect,
        preview_out,
    })
}

fn parse_doctor_run(args: &[OsString]) -> Option<Invocation> {
    let mut checks = None;
    let mut index = 0;
    while index < args.len() {
        if args[index] == "--checks" && index + 1 < args.len() {
            checks = Some(LocalCheck::parse_list(args[index + 1].to_str()?)?);
            index += 2;
        } else if args[index] == "--offline" {
            index += 1;
        } else if args[index] == "--online" {
            // Network diagnostic probes are a later slice: refuse the
            // opt-in honestly rather than silently ignoring it.
            return None;
        } else {
            return None;
        }
    }
    Some(Invocation::DoctorRun {
        checks: checks.unwrap_or_else(|| DEFAULT_CHECKS.to_vec()),
    })
}

fn parse_doctor_preview(args: &[OsString]) -> Option<Invocation> {
    let mut checks = None;
    let mut targets: Vec<NetworkTarget> = Vec::new();
    let mut offline = false;
    let mut index = 0;
    while index < args.len() {
        let argument = args[index].as_os_str();
        if argument == OsStr::new("--offline") && !offline {
            offline = true;
            index += 1;
            continue;
        }
        if argument == OsStr::new("--checks") && checks.is_none() && index + 1 < args.len() {
            checks = Some(LocalCheck::parse_list(args[index + 1].to_str()?)?);
            index += 2;
            continue;
        }
        if argument == OsStr::new("--network-target") && index + 1 < args.len() {
            let target = NetworkTarget::parse(args[index + 1].to_str()?)?;
            if targets.contains(&target) || targets.len() >= MAX_NETWORK_TARGETS {
                return None;
            }
            targets.push(target);
            index += 2;
            continue;
        }
        return None;
    }
    Some(Invocation::DoctorPreview {
        checks: checks.unwrap_or_else(|| DEFAULT_CHECKS.to_vec()),
        targets,
    })
}

/// Parse `form fill --plan PLAN --input INPUT --output OUTPUT` —
/// the private execution verb. All three flags are required: the
/// destination is an explicit human choice, never a plan-carried
/// or defaulted path.
fn parse_form_fill(args: &[OsString]) -> Option<Invocation> {
    let mut plan = None;
    let mut input = None;
    let mut output = None;
    let mut index = 0;
    while index < args.len() {
        let flag = args[index].as_os_str();
        let value = args.get(index + 1)?;
        if flag == OsStr::new("--plan") {
            plan = Some(PathBuf::from(value.as_os_str()));
        } else if flag == OsStr::new("--input") {
            input = Some(PathBuf::from(value.as_os_str()));
        } else if flag == OsStr::new("--output") {
            output = Some(PathBuf::from(value.as_os_str()));
        } else {
            return None;
        }
        index += 2;
    }
    Some(Invocation::FormFill {
        plan: plan?,
        input: input?,
        output: output?,
    })
}

fn parse_form_preview(args: &[OsString]) -> Option<Invocation> {
    let mut input = None;
    let mut mapping = None;
    let mut plan_out = None;
    let mut index = 0;
    while index < args.len() {
        let flag = args[index].as_os_str();
        if index + 1 >= args.len() {
            return None;
        }
        let value = PathBuf::from(args[index + 1].as_os_str());
        if flag == "--input" && input.is_none() {
            input = Some(value);
        } else if flag == "--mapping" && mapping.is_none() {
            mapping = Some(value);
        } else if flag == "--plan-out" && plan_out.is_none() {
            plan_out = Some(value);
        } else {
            return None;
        }
        index += 2;
    }
    Some(Invocation::FormPreview {
        input: input?,
        mapping: mapping?,
        plan_out,
    })
}

/// Validate the reference-to-target mapping against the inspected form
/// without vault access, value resolution or any write — the plan is
/// persisted only when an explicit new-file destination is requested.
/// Execute a private form fill: the human confirms in the terminal —
/// never through piped input, which an agent process controls — then
/// the runner performs the exact ceremony. The envelope carries only
/// the opaque receipt; values never leave the vault boundary.
/// The human minting ceremony for delegated fills: terminal-gated
/// exactly like direct filling — the agent surface cannot reach this
/// trusted path. Displays the same review and mints the single-use
/// approval token the MCP execute consumes.
fn form_fill_approve(plan: PathBuf, input: PathBuf, output: PathBuf, json: bool) -> ExitCode {
    use std::io::IsTerminal;
    let fail = |reason: &'static str| {
        emit(
            ResultEnvelope::failure(
                "form-fill-approve",
                SemanticError::with_code(ErrorKind::OperationalFailure, reason),
            ),
            json,
        )
    };
    if !std::io::stdin().is_terminal() {
        return fail("authorization-unavailable");
    }
    let plan_bytes = match std::fs::read(&plan) {
        Ok(bytes) => bytes,
        Err(_) => return fail("plan-unreadable"),
    };
    let input_bytes = match std::fs::read(&input) {
        Ok(bytes) => bytes,
        Err(_) => return fail("input-unreadable"),
    };
    let vault_directory = match signet::identity::catalog_dir() {
        Ok(directory) => directory,
        Err(_) => return fail("fill-vault-unavailable"),
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0);
    let mut prompt = |text: &str| -> Result<String, signet::form_fill_run::FillRunError> {
        eprintln!("{text}");
        let mut answer = String::new();
        std::io::stdin()
            .read_line(&mut answer)
            .map_err(|_| signet::form_fill_run::FillRunError::AuthorizationUnavailable)?;
        Ok(answer.trim_end().to_string())
    };
    match signet::form_fill_run::approve_fill_delegated(
        &plan_bytes,
        &input_bytes,
        &output,
        &vault_directory,
        &vault_directory,
        now,
        &mut prompt,
    ) {
        Ok(token) => emit(
            ResultEnvelope::success(
                "form-fill-approve",
                ResultData::CryptoApprove {
                    token,
                    expires_epoch: now + signet::approvals::APPROVAL_TTL_SECONDS,
                },
                &[],
            ),
            json,
        ),
        Err(error) => fail(error.reason()),
    }
}

fn form_fill(plan: PathBuf, input: PathBuf, output: PathBuf, json: bool) -> ExitCode {
    use std::io::IsTerminal;
    let fail = |reason: &'static str| {
        emit(
            ResultEnvelope::failure(
                "form-fill",
                SemanticError::with_code(ErrorKind::OperationalFailure, reason),
            ),
            json,
        )
    };
    if !std::io::stdin().is_terminal() {
        return fail("authorization-unavailable");
    }
    let plan_bytes = match std::fs::read(&plan) {
        Ok(bytes) => bytes,
        Err(_) => return fail("plan-unreadable"),
    };
    let input_bytes = match std::fs::read(&input) {
        Ok(bytes) => bytes,
        Err(_) => return fail("input-unreadable"),
    };
    let vault_directory = match signet::identity::catalog_dir() {
        Ok(directory) => directory,
        Err(_) => return fail("fill-vault-unavailable"),
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0);
    // The confirmation displays on stderr — stdout stays machine-only —
    // and reads through the same hidden-input console path as the
    // identity UI. This is the v1 trusted local path; anti-spoofing
    // against a hostile same-user process is an explicitly documented
    // release gate, not a solved property.
    let mut prompt = |text: &str| -> Result<String, signet::form_fill_run::FillRunError> {
        eprintln!("{text}");
        let mut answer = String::new();
        std::io::stdin()
            .read_line(&mut answer)
            .map_err(|_| signet::form_fill_run::FillRunError::AuthorizationUnavailable)?;
        Ok(answer.trim_end().to_string())
    };
    match signet::form_fill_run::run_fill(
        &plan_bytes,
        &input_bytes,
        &output,
        &vault_directory,
        now,
        &mut prompt,
    ) {
        Ok(receipt) => emit(
            ResultEnvelope::success(
                "form-fill",
                ResultData::FormFill {
                    fields_filled: receipt.fields_filled,
                    persistent_write: receipt.persistent_write,
                },
                &[],
            ),
            json,
        ),
        Err(error) => fail(error.reason()),
    }
}

fn form_preview(
    input: PathBuf,
    mapping: PathBuf,
    plan_out: Option<PathBuf>,
    json: bool,
) -> ExitCode {
    use signet::form_preview::{parse_mapping, preview_fill};
    let fail = |reason: &'static str| {
        emit(
            ResultEnvelope::failure(
                "form-preview",
                SemanticError::with_code(ErrorKind::InvalidInput, reason),
            ),
            json,
        )
    };
    let read = |path: &PathBuf| {
        std::fs::read(path)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
    };
    let result = (|| {
        let mapping_text = match read(&mapping) {
            Some(text) => text,
            None => return Err("mapping-unreadable"),
        };
        let validated = match parse_mapping(&mapping_text) {
            Ok(validated) => validated,
            Err(error) => return Err(error.reason()),
        };
        let bytes = match signet::pdf_parse::read_path(&input) {
            Ok(bytes) => bytes,
            Err(error) => return Err(error.reason()),
        };
        use sha2::Digest as _;
        let sha256 = format!("{:x}", sha2::Sha256::digest(&bytes));
        let (_, document) = match signet::pdf_parse::parse_bytes(&bytes) {
            Ok(parsed) => parsed,
            Err(error) => return Err(error.reason()),
        };
        let inspection = match signet::form_inspect::inspect_forms(&document) {
            Ok(inspection) => inspection,
            Err(error) => return Err(error.reason()),
        };
        let mut preview = preview_fill(sha256, &inspection, &validated);
        if let Some(destination) = plan_out {
            let canonical = serde_json::json!({
                "schema": "signet.form.fill.plan.v1",
                "input_sha256": preview.input_sha256,
                "identity_ref": preview.identity_ref,
                "mappings": validated.entries.iter().map(|(target, value_ref)| {
                    serde_json::json!({"target": target, "value_ref": value_ref})
                }).collect::<Vec<_>>(),
            });
            let bytes = canonical.to_string();
            match signet::publish::publish_new_file(&destination, bytes.as_bytes()) {
                Ok(()) => preview.persistent_write = true,
                Err(_) => return Err("plan-out-publish-failed"),
            }
        }
        Ok(preview)
    })();
    match result {
        Ok(preview) => emit(
            ResultEnvelope::success(
                "form-preview",
                ResultData::FormPreview(Box::new(preview)),
                &[],
            ),
            json,
        ),
        Err(reason) => fail(reason),
    }
}

fn parse_cert_export_approve(args: &[OsString]) -> Option<Invocation> {
    let mut fixture = None;
    let mut fingerprint = None;
    let mut output = None;
    let mut index = 0;
    while index < args.len() {
        let flag = args[index].as_os_str();
        if index + 1 >= args.len() {
            return None;
        }
        if flag == "--fixture" && fixture.is_none() {
            fixture = Some(PathBuf::from(args[index + 1].as_os_str()));
        } else if flag == "--fingerprint" && fingerprint.is_none() {
            fingerprint = Some(args[index + 1].to_str()?.to_string());
        } else if flag == "--output" && output.is_none() {
            output = Some(PathBuf::from(args[index + 1].as_os_str()));
        } else {
            return None;
        }
        index += 2;
    }
    Some(Invocation::CertExportApprove {
        fixture: fixture?,
        fingerprint: fingerprint?,
        output: output?,
    })
}

/// The interactive human side of the export ceremony: validates
/// exactly as execution would — certificate resolution, destination
/// absence — then mints a single-use approval binding the fixture
/// content digest, fingerprint and destination byte-exactly. The token
/// reaches only the human's result envelope; frames carry nothing else.
fn cert_export_approve(
    fixture: PathBuf,
    fingerprint: String,
    output: PathBuf,
    json: bool,
) -> ExitCode {
    let fail = |reason: &'static str| {
        emit(
            ResultEnvelope::failure(
                "cert-export-approve",
                SemanticError::with_code(ErrorKind::InvalidInput, reason),
            ),
            json,
        )
    };
    let preview = match signet::token::export_preview_fixture(&fixture, &fingerprint, &output) {
        Ok(preview) => preview,
        Err(error) => return fail(error.reason()),
    };
    let Some(output_string) = signet::approvals::canonical_destination_string(&output) else {
        return fail("cert-export-invalid-criteria");
    };
    let digest = signet::approvals::param_digest(
        "cert-export-execute",
        &[&preview.fixture_sha256, &fingerprint, &output_string],
    );
    let directory = match signet::identity::catalog_dir() {
        Ok(directory) => directory,
        Err(_) => return fail("approval-registry-unavailable"),
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    match signet::approvals::mint(&directory, "cert-export-execute", &digest, now) {
        Ok(token) => emit(
            ResultEnvelope::success(
                "cert-export-approve",
                ResultData::CryptoApprove {
                    token,
                    expires_epoch: now + signet::approvals::APPROVAL_TTL_SECONDS,
                },
                &[],
            ),
            json,
        ),
        Err(_) => fail("approval-registry-unavailable"),
    }
}

fn parse_cert_export_preview(args: &[OsString]) -> Option<Invocation> {
    let mut fixture = None;
    let mut fingerprint = None;
    let mut output = None;
    let mut plan_out = None;
    let mut index = 0;
    while index < args.len() {
        let flag = args[index].as_os_str();
        if index + 1 >= args.len() {
            return None;
        }
        if flag == "--fixture" && fixture.is_none() {
            fixture = Some(PathBuf::from(args[index + 1].as_os_str()));
        } else if flag == "--fingerprint" && fingerprint.is_none() {
            fingerprint = Some(args[index + 1].to_str()?.to_string());
        } else if flag == "--output" && output.is_none() {
            output = Some(PathBuf::from(args[index + 1].as_os_str()));
        } else if flag == "--plan-out" && plan_out.is_none() {
            plan_out = Some(PathBuf::from(args[index + 1].as_os_str()));
        } else {
            return None;
        }
        index += 2;
    }
    Some(Invocation::CertExportPreview {
        fixture: fixture?,
        fingerprint: fingerprint?,
        output: output?,
        plan_out,
    })
}

fn export_plan_json(
    preview: &signet::token::ExportPreview,
    fixture: &std::path::Path,
) -> serde_json::Value {
    serde_json::json!({
        "schema": "signet.cert.export.plan.v1",
        "fixture": fixture.to_string_lossy(),
        "fixture_sha256": preview.fixture_sha256,
        "fingerprint": preview.fingerprint,
        "output": preview.output,
    })
}

/// Export preview validates the certificate resolution and destination
/// without writing the certificate — the optional plan file is the
/// only persistent artifact, published atomically without overwrite.
fn cert_export_preview(
    fixture: PathBuf,
    fingerprint: String,
    output: PathBuf,
    plan_out: Option<PathBuf>,
    json: bool,
) -> ExitCode {
    let preview = match signet::token::export_preview_fixture(&fixture, &fingerprint, &output) {
        Ok(preview) => preview,
        Err(error) => {
            return emit(
                ResultEnvelope::failure(
                    "cert-export-preview",
                    SemanticError::with_code(ErrorKind::InvalidInput, error.reason()),
                ),
                json,
            );
        }
    };
    if let Some(destination) = &plan_out {
        let plan = export_plan_json(&preview, &fixture);
        if signet::publish::publish_new_file(destination, plan.to_string().as_bytes()).is_err() {
            return emit(
                ResultEnvelope::failure(
                    "cert-export-preview",
                    SemanticError::with_code(
                        ErrorKind::InvalidInput,
                        "cert-export-plan-out-publish-failed",
                    ),
                ),
                json,
            );
        }
    }
    emit(
        ResultEnvelope::success(
            "cert-export-preview",
            ResultData::CertExportPreview(Box::new(preview), plan_out.is_some()),
            &[],
        ),
        json,
    )
}

/// Export executes only against a revalidated plan: fixture content
/// unchanged, certificate resolvable exactly once, destination still
/// absent. The write carries public certificate bytes only — fixtures
/// contain no key material and nothing here could reach it if they did.
fn cert_export(plan: PathBuf, json: bool) -> ExitCode {
    let fail = |reason: &'static str| {
        emit(
            ResultEnvelope::failure(
                "cert-export",
                SemanticError::with_code(ErrorKind::InvalidInput, reason),
            ),
            json,
        )
    };
    let Ok(plan_text) = std::fs::read_to_string(&plan) else {
        return fail("cert-export-plan-unreadable");
    };
    if plan_text.len() > 64 * 1024 {
        return fail("cert-export-plan-oversized");
    }
    let Ok(plan_json) = serde_json::from_str::<serde_json::Value>(&plan_text) else {
        return fail("cert-export-plan-malformed");
    };
    if plan_json["schema"] != "signet.cert.export.plan.v1" {
        return fail("cert-export-plan-malformed");
    }
    let (Some(fixture), Some(fixture_sha256), Some(fingerprint), Some(output)) = (
        plan_json["fixture"].as_str(),
        plan_json["fixture_sha256"].as_str(),
        plan_json["fingerprint"].as_str(),
        plan_json["output"].as_str(),
    ) else {
        return fail("cert-export-plan-malformed");
    };
    let output_path = PathBuf::from(output);
    match signet::token::export_revalidate(
        std::path::Path::new(fixture),
        fixture_sha256,
        fingerprint,
        &output_path,
    ) {
        Ok(der) => {
            if signet::publish::publish_new_file(&output_path, &der).is_err() {
                return fail("cert-export-publish-failed");
            }
            emit(
                ResultEnvelope::success(
                    "cert-export",
                    ResultData::CertExport {
                        fingerprint: fingerprint.into(),
                        output: output.into(),
                        byte_length: der.len(),
                    },
                    &[],
                ),
                json,
            )
        }
        Err(error) => fail(error.reason()),
    }
}

fn parse_cert_inspect(args: &[OsString]) -> Option<Invocation> {
    let mut fixture = None;
    let mut fingerprint = None;
    let mut index = 0;
    while index < args.len() {
        let flag = args[index].as_os_str();
        if index + 1 >= args.len() {
            return None;
        }
        if flag == "--fixture" && fixture.is_none() {
            fixture = Some(PathBuf::from(args[index + 1].as_os_str()));
        } else if flag == "--fingerprint" && fingerprint.is_none() {
            fingerprint = Some(args[index + 1].to_str()?.to_string());
        } else {
            return None;
        }
        index += 2;
    }
    Some(Invocation::CertInspect {
        fixture,
        fingerprint,
    })
}

/// Certificate metadata inspection through the synthetic fixture
/// contract: type, fingerprint, issuer, validity, key usage and key
/// capability — public data only, never a login, never a write.
fn cert_inspect(fixture: Option<PathBuf>, fingerprint: Option<String>, json: bool) -> ExitCode {
    let result = match fixture {
        None => ResultEnvelope::failure(
            "cert-inspect",
            SemanticError::with_code(
                ErrorKind::OperationalFailure,
                "live-token-discovery-unsupported",
            ),
        ),
        Some(fixture) => {
            match signet::token::inspect_certificates_fixture(&fixture, fingerprint.as_deref()) {
                Ok(inspection) => ResultEnvelope::success(
                    "cert-inspect",
                    ResultData::CertInspection(Box::new(inspection)),
                    &[],
                ),
                Err(error) => ResultEnvelope::failure(
                    "cert-inspect",
                    SemanticError::with_code(ErrorKind::InvalidInput, error.reason()),
                ),
            }
        }
    };
    emit(result, json)
}

/// Offline read-only AcroForm structural inspection: field selectors,
/// types, flags and input digest — never values, never vault access,
/// never writes. Active content is structural data only.
fn form_inspect(path: PathBuf, json: bool) -> ExitCode {
    use signet::form_inspect::inspect_forms;
    let result = match signet::pdf_parse::read_path(&path).and_then(|bytes| {
        use sha2::Digest as _;
        let sha256 = format!("{:x}", sha2::Sha256::digest(&bytes));
        signet::pdf_parse::parse_bytes(&bytes).map(|(_, document)| (sha256, document))
    }) {
        Err(error) => ResultEnvelope::failure("form-inspect", pdf_error(error)),
        Ok((sha256, document)) => match inspect_forms(&document) {
            Ok(inspection) => ResultEnvelope::success(
                "form-inspect",
                ResultData::FormInspection(Box::new(inspection), sha256),
                &[],
            ),
            Err(error) => ResultEnvelope::failure(
                "form-inspect",
                SemanticError::with_code(ErrorKind::InvalidInput, error.reason()),
            ),
        },
    };
    emit(result, json)
}

fn inspect_path(path: PathBuf, json: bool) -> ExitCode {
    let result = match open_read_only(&path) {
        Ok(_file) => {
            ResultEnvelope::success("inspect-path", ResultData::InspectPath, INSPECT_WARNINGS)
        }
        Err(error) => ResultEnvelope::failure("inspect-path", boundary_error(error)),
    };
    emit(result, json)
}

const CRYPTO_WARNINGS: &[&str] = &[
    "preview-not-a-signature-or-authorization",
    "cbc-envelope-integrity-not-provided",
];

fn read_crypto_input(path: &PathBuf) -> Result<Vec<u8>, SemanticError> {
    let bytes = std::fs::read(path)
        .map_err(|_| SemanticError::with_code(ErrorKind::IoFailure, "input-read-failed"))?;
    if bytes.len() > 64 * 1024 * 1024 {
        return Err(SemanticError::with_code(
            ErrorKind::InvalidInput,
            "envelope-input-oversized",
        ));
    }
    Ok(bytes)
}

fn read_recipient_ders(paths: &[PathBuf]) -> Result<Vec<Vec<u8>>, SemanticError> {
    let mut ders = Vec::new();
    for path in paths {
        let der = std::fs::read(path)
            .map_err(|_| SemanticError::with_code(ErrorKind::IoFailure, "recipient-read-failed"))?;
        ders.push(der);
    }
    Ok(ders)
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    format!("{:x}", sha2::Sha256::digest(bytes))
}

/// Validate exactly as execute would, then mint the approval token the
/// human hands to the agent. Validation failure means no token exists
/// for invalid operations — approval never blesses a broken operation.
fn crypto_encrypt_approve(
    input: PathBuf,
    recipients: Vec<PathBuf>,
    output: PathBuf,
    json: bool,
) -> ExitCode {
    let result = match (|| {
        let content = read_crypto_input(&input)?;
        let ders = read_recipient_ders(&recipients)?;
        let captured = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let preview = signet::encrypt_preview::preview_encrypt(&content, &ders, captured)
            .map_err(|error| SemanticError::with_code(ErrorKind::InvalidInput, error.reason()))?;
        for recipient in &preview.recipients {
            if !recipient.usage_problems.is_empty()
                || recipient.validity_at_capture != "valid"
                || recipient.encryption_usage == "incapable"
            {
                return Err(SemanticError::with_code(
                    ErrorKind::OperationBlocked,
                    "recipient-problems-block-execution",
                ));
            }
        }
        if !preview.duplicates_rejected.is_empty() {
            return Err(SemanticError::with_code(
                ErrorKind::OperationBlocked,
                "duplicate-recipients-block-execution",
            ));
        }
        let mut recipient_digests: Vec<String> = ders.iter().map(|d| sha256_hex(d)).collect();
        recipient_digests.sort();
        let digest = signet::approvals::param_digest(
            "crypto-encrypt-execute",
            &[
                sha256_hex(&content),
                output.to_string_lossy().into_owned(),
                recipient_digests.join(","),
            ]
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        );
        let directory = signet::identity::catalog_dir().map_err(|_| {
            SemanticError::with_code(
                ErrorKind::OperationalFailure,
                "approval-registry-unavailable",
            )
        })?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let token = signet::approvals::mint(&directory, "crypto-encrypt-execute", &digest, now)
            .map_err(|_| {
                SemanticError::with_code(
                    ErrorKind::OperationalFailure,
                    "approval-registry-unavailable",
                )
            })?;
        Ok((token, now + signet::approvals::APPROVAL_TTL_SECONDS))
    })() {
        Ok((token, expires_epoch)) => ResultEnvelope::success(
            "crypto-encrypt-approve",
            ResultData::CryptoApprove {
                token,
                expires_epoch,
            },
            &[],
        ),
        Err(error) => ResultEnvelope::failure("crypto-encrypt-approve", error),
    };
    emit(result, json)
}

fn crypto_decrypt_approve(input: PathBuf, output: PathBuf, json: bool) -> ExitCode {
    let result = match (|| {
        let bytes = read_crypto_input(&input)?;
        // The envelope must parse as enveloped data — approval never
        // blesses a malformed operation.
        signet::encrypt_preview::preview_envelope(&bytes)
            .map_err(|error| SemanticError::with_code(ErrorKind::InvalidInput, error.reason()))?;
        let digest = signet::approvals::param_digest(
            "crypto-decrypt-execute",
            &[&sha256_hex(&bytes), &output.to_string_lossy()],
        );
        let directory = signet::identity::catalog_dir().map_err(|_| {
            SemanticError::with_code(
                ErrorKind::OperationalFailure,
                "approval-registry-unavailable",
            )
        })?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let token = signet::approvals::mint(&directory, "crypto-decrypt-execute", &digest, now)
            .map_err(|_| {
                SemanticError::with_code(
                    ErrorKind::OperationalFailure,
                    "approval-registry-unavailable",
                )
            })?;
        Ok((token, now + signet::approvals::APPROVAL_TTL_SECONDS))
    })() {
        Ok((token, expires_epoch)) => ResultEnvelope::success(
            "crypto-decrypt-approve",
            ResultData::CryptoApprove {
                token,
                expires_epoch,
            },
            &[],
        ),
        Err(error) => ResultEnvelope::failure("crypto-decrypt-approve", error),
    };
    emit(result, json)
}

fn crypto_decrypt_preview(input: PathBuf, json: bool) -> ExitCode {
    let result = match read_crypto_input(&input) {
        Ok(bytes) => match signet::encrypt_preview::preview_envelope(&bytes) {
            Ok(preview) => ResultEnvelope::success(
                "crypto-decrypt-preview",
                ResultData::CryptoDecryptPreview(Box::new(preview)),
                CRYPTO_WARNINGS,
            ),
            Err(error) => ResultEnvelope::failure(
                "crypto-decrypt-preview",
                SemanticError::with_code(ErrorKind::InvalidInput, error.reason()),
            ),
        },
        Err(error) => ResultEnvelope::failure("crypto-decrypt-preview", error),
    };
    emit(result, json)
}

#[cfg(windows)]
fn open_decrypt_store(
    store_pfx: Option<PathBuf>,
    pfx_password: Option<String>,
) -> Result<windows_sys::Win32::Security::Cryptography::HCERTSTORE, SemanticError> {
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CertOpenSystemStoreW, PFXImportCertStore,
    };
    if let (Some(pfx), Some(password)) = (store_pfx, pfx_password) {
        // Fixture pathway: synthetic keys in a memory store — never the
        // user's real store, never persisted.
        let bytes = std::fs::read(pfx)
            .map_err(|_| SemanticError::with_code(ErrorKind::IoFailure, "input-read-failed"))?;
        let wide: Vec<u16> = password.encode_utf16().chain(std::iter::once(0)).collect();
        let blob = CRYPT_INTEGER_BLOB {
            cbData: bytes.len() as u32,
            pbData: bytes.as_ptr() as *mut u8,
        };
        let store = unsafe { PFXImportCertStore(&blob, wide.as_ptr(), 0) };
        if store.is_null() {
            return Err(SemanticError::with_code(
                ErrorKind::InvalidInput,
                "pfx-import-failed",
            ));
        }
        return Ok(store);
    }
    // Production pathway: the current user's personal store, read-only —
    // decryption keys never leave their store.
    let my: Vec<u16> = "My".encode_utf16().chain(std::iter::once(0)).collect();
    let store = unsafe { CertOpenSystemStoreW(0, my.as_ptr()) };
    if store.is_null() {
        return Err(SemanticError::with_code(
            ErrorKind::OperationalFailure,
            "decrypt-platform-failure",
        ));
    }
    Ok(store)
}

fn crypto_decrypt_execute(
    input: PathBuf,
    output: PathBuf,
    store_pfx: Option<PathBuf>,
    pfx_password: Option<String>,
    json: bool,
) -> ExitCode {
    let result = match (|| {
        let bytes = read_crypto_input(&input)?;
        let store = open_decrypt_store(store_pfx, pfx_password)?;
        let plaintext = {
            let outcome = signet::cms_decrypt::decrypt_envelope(&bytes, &mut [store]);
            unsafe {
                windows_sys::Win32::Security::Cryptography::CertCloseStore(store, 0);
            }
            outcome.map_err(|error| {
                SemanticError::with_code(ErrorKind::OperationalFailure, error.reason())
            })?
        };
        signet::publish::publish_new_file(&output, &plaintext).map_err(|_| {
            SemanticError::with_code(ErrorKind::OperationBlocked, "destination-exists")
        })?;
        Ok(plaintext.len() as u64)
    })() {
        Ok(byte_length) => ResultEnvelope::success(
            "crypto-decrypt-execute",
            ResultData::CryptoDecryptExecute { byte_length },
            CRYPTO_WARNINGS,
        ),
        Err(error) => ResultEnvelope::failure("crypto-decrypt-execute", error),
    };
    emit(result, json)
}

fn crypto_encrypt_preview(input: PathBuf, recipients: Vec<PathBuf>, json: bool) -> ExitCode {
    let result = match (|| {
        let content = read_crypto_input(&input)?;
        let ders = read_recipient_ders(&recipients)?;
        let captured = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        signet::encrypt_preview::preview_encrypt(&content, &ders, captured)
            .map_err(|error| SemanticError::with_code(ErrorKind::InvalidInput, error.reason()))
    })() {
        Ok(preview) => ResultEnvelope::success(
            "crypto-encrypt-preview",
            ResultData::CryptoEncryptPreview(Box::new(preview)),
            CRYPTO_WARNINGS,
        ),
        Err(error) => ResultEnvelope::failure("crypto-encrypt-preview", error),
    };
    emit(result, json)
}

fn crypto_encrypt_execute(
    input: PathBuf,
    recipients: Vec<PathBuf>,
    output: PathBuf,
    json: bool,
) -> ExitCode {
    let result = match (|| {
        let content = read_crypto_input(&input)?;
        let ders = read_recipient_ders(&recipients)?;
        // Re-validate recipients at execution time: a certificate the
        // preview would flag as expired or encryption-incapable refuses
        // here — execution never encrypts for a problematic recipient.
        let captured = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let preview = signet::encrypt_preview::preview_encrypt(&content, &ders, captured)
            .map_err(|error| SemanticError::with_code(ErrorKind::InvalidInput, error.reason()))?;
        for recipient in &preview.recipients {
            if !recipient.usage_problems.is_empty()
                || recipient.validity_at_capture != "valid"
                || recipient.encryption_usage == "incapable"
            {
                return Err(SemanticError::with_code(
                    ErrorKind::OperationBlocked,
                    "recipient-problems-block-execution",
                ));
            }
        }
        if !preview.duplicates_rejected.is_empty() {
            return Err(SemanticError::with_code(
                ErrorKind::OperationBlocked,
                "duplicate-recipients-block-execution",
            ));
        }
        let envelope = signet::cms_envelope::envelop_encrypt(&content, &ders).map_err(|error| {
            SemanticError::with_code(ErrorKind::OperationalFailure, error.reason())
        })?;
        signet::publish::publish_new_file(&output, &envelope.bytes).map_err(|_| {
            SemanticError::with_code(ErrorKind::OperationBlocked, "destination-exists")
        })?;
        Ok((envelope.recipient_count, envelope.bytes.len() as u64))
    })() {
        Ok((recipient_count, byte_length)) => ResultEnvelope::success(
            "crypto-encrypt-execute",
            ResultData::CryptoEncryptExecute {
                recipient_count,
                byte_length,
            },
            CRYPTO_WARNINGS,
        ),
        Err(error) => ResultEnvelope::failure("crypto-encrypt-execute", error),
    };
    emit(result, json)
}

fn hash_path(path: PathBuf, json: bool) -> ExitCode {
    let result = match hash_file_path(&path) {
        Ok(fingerprint) => ResultEnvelope::success(
            "file-hash",
            ResultData::FileHash {
                sha256: fingerprint.sha256,
                byte_length: fingerprint.byte_length,
                limit_bytes: MAX_INPUT_BYTES,
            },
            FILE_HASH_WARNINGS,
        ),
        Err(error) => ResultEnvelope::failure("file-hash", hash_error(error)),
    };
    emit(result, json)
}

fn identity_list(json: bool) -> ExitCode {
    let result = match identity::catalog_dir().and_then(|dir| identity::list(&dir)) {
        Ok(entries) => ResultEnvelope::success(
            "identity-list",
            ResultData::IdentityList(entries),
            IDENTITY_WARNINGS,
        ),
        Err(error) => ResultEnvelope::failure("identity-list", catalog_error(error)),
    };
    emit(result, json)
}

fn token_list(path: Option<PathBuf>, json: bool) -> ExitCode {
    let result = match path {
        None => ResultEnvelope::failure(
            "token-list",
            SemanticError::with_code(
                ErrorKind::OperationalFailure,
                "live-token-discovery-unsupported",
            ),
        ),
        Some(path) => match token::discover_fixture(&path) {
            Ok(report) => ResultEnvelope::success(
                "token-list",
                ResultData::TokenList(Box::new(report)),
                TOKEN_WARNINGS,
            ),
            Err(error) => ResultEnvelope::failure("token-list", token_error(error)),
        },
    };
    emit(result, json)
}

fn token_error(error: TokenError) -> SemanticError {
    use ErrorKind::*;
    use TokenError::*;
    let (kind, code) = match error {
        Open(error) => return boundary_error(error),
        ReadFailed => (IoFailure, "input-read-failed"),
        InvalidFixture => (InvalidInput, "token-fixture-invalid"),
        NoToken => (MissingToken, "token-not-found"),
        AmbiguousToken => (MissingToken, "token-ambiguous"),
    };
    SemanticError::with_code(kind, code)
}

fn mcp_serve() -> ExitCode {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let stderr = io::stderr();
    let mut input = io::BufReader::new(stdin.lock());
    let mut output = stdout.lock();
    let mut diagnostics = stderr.lock();
    ExitCode::from(signet::mcp::serve_stdio(
        &mut input,
        &mut output,
        &mut diagnostics,
    ))
}

fn validate_plan(expected: Option<String>, json: bool) -> ExitCode {
    let result = match read_plan_stdin() {
        Err(error) => ResultEnvelope::failure("plan-validate", error),
        Ok(text) => match CanonicalPlan::validate_text(&text, expected.as_deref()) {
            Ok((_canonical, digest)) => ResultEnvelope::success(
                "plan-validate",
                ResultData::Plan {
                    digest: digest.into_boxed_str(),
                },
                PLAN_WARNINGS,
            ),
            Err(error) => ResultEnvelope::failure("plan-validate", plan_error(error)),
        },
    };
    emit(result, json)
}

fn batch_execute_verb(
    plan: PathBuf,
    authorize: Option<String>,
    fixture: Option<PathBuf>,
    json: bool,
) -> ExitCode {
    use signet::batch_execute::{BatchExecuteError, execute_manifest_plan, journal_path_for};
    // Exactly the sign-execute discipline: without a fixture there is
    // no certificate resolution path and execution fails closed.
    let Some(fixture) = fixture else {
        return emit(
            ResultEnvelope::failure(
                "batch-execute",
                SemanticError::with_code(ErrorKind::MissingToken, "certificate-unresolved"),
            ),
            json,
        );
    };
    let result = match std::fs::read_to_string(&plan) {
        Err(_) => ResultEnvelope::failure(
            "batch-execute",
            SemanticError::with_code(ErrorKind::InvalidInput, "plan-unreadable"),
        ),
        Ok(text) => {
            let journal = journal_path_for(&plan);
            match execute_manifest_plan(&text, authorize.as_deref(), &journal, &fixture) {
                Ok(execution) => ResultEnvelope::success(
                    "batch-execute",
                    ResultData::BatchExecute(Box::new(execution)),
                    &[],
                ),
                Err(error) => {
                    let kind = match error {
                        BatchExecuteError::PlanUnreadable | BatchExecuteError::ManifestInvalid => {
                            ErrorKind::InvalidInput
                        }
                        BatchExecuteError::AuthorizationMissing
                        | BatchExecuteError::AuthorizationMismatch
                        | BatchExecuteError::CertificateUnresolved => ErrorKind::MissingToken,
                        _ => ErrorKind::OperationBlocked,
                    };
                    ResultEnvelope::failure(
                        "batch-execute",
                        SemanticError::new(kind, error.reason(), "Batch execution failed."),
                    )
                }
            }
        }
    };
    emit(result, json)
}

fn batch_preview(json: bool) -> ExitCode {
    let result = match read_batch_manifest_stdin() {
        Err(error) => ResultEnvelope::failure("batch-preview", error),
        Ok(text) => match preview_batch_manifest(&text) {
            Ok(preview) => ResultEnvelope::success(
                "batch-preview",
                ResultData::BatchPreview(Box::new(preview)),
                BATCH_PREVIEW_WARNINGS,
            ),
            Err(error) => ResultEnvelope::failure("batch-preview", batch_preview_error(error)),
        },
    };
    emit(result, json)
}

fn read_batch_manifest_stdin() -> Result<String, SemanticError> {
    let mut bytes = Vec::new();
    std::io::stdin()
        .lock()
        .take(MAX_BATCH_MANIFEST_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| SemanticError::canonical(ErrorKind::IoFailure))?;
    if bytes.len() > MAX_BATCH_MANIFEST_BYTES {
        return Err(SemanticError::new(
            ErrorKind::InvalidInput,
            "batch-manifest-too-large",
            "Invalid input.",
        ));
    }
    String::from_utf8(bytes)
        .map_err(|_| SemanticError::new(ErrorKind::InvalidInput, "invalid-input", "Invalid input."))
}

fn batch_preview_error(error: BatchPreviewError) -> SemanticError {
    match error {
        BatchPreviewError::Invalid(code) => {
            SemanticError::new(ErrorKind::InvalidInput, code, "Invalid input.")
        }
        BatchPreviewError::Blocked(code) => {
            SemanticError::new(ErrorKind::OperationBlocked, code, "Operation blocked.")
        }
        BatchPreviewError::Hash(error) => hash_error(error),
        BatchPreviewError::Path(error) => boundary_error(error),
    }
}

fn document_preview(
    path: PathBuf,
    page: u32,
    rect: Option<String>,
    preview_out: Option<PathBuf>,
    json: bool,
) -> ExitCode {
    if preview_out.is_none() {
        let result = match preview_document(&path, page, rect.as_deref()) {
            Ok(preview) => ResultEnvelope::success(
                "document-preview",
                ResultData::DocumentPreview(Box::new(preview)),
                DOCUMENT_PREVIEW_WARNINGS,
            ),
            Err(error) => {
                ResultEnvelope::failure("document-preview", document_preview_error(error))
            }
        };
        return emit(result, json);
    }
    let result = document_preview_with_image(&path, page, rect.as_deref(), preview_out.as_deref());
    emit(result, json)
}

/// Image-requesting preview: read the input once through the boundary and
/// drive both the metadata verdict and the rasterization from those same
/// bytes. The artifact publishes atomically without overwrite.
fn document_preview_with_image(
    path: &std::path::Path,
    page: u32,
    rect: Option<&str>,
    preview_out: Option<&std::path::Path>,
) -> ResultEnvelope {
    use signet::pdf_preview_image::{PublishPreviewError, publish_preview_png};
    let bytes = match signet::pdf_parse::read_path(path) {
        Ok(bytes) => bytes,
        Err(error) => {
            return ResultEnvelope::failure("document-preview", pdf_error(error));
        }
    };
    let (_, document) = match signet::pdf_parse::parse_bytes(&bytes) {
        Ok(parsed) => parsed,
        Err(error) => {
            return ResultEnvelope::failure("document-preview", pdf_error(error));
        }
    };
    let sha256 = {
        use sha2::Digest as _;
        format!("{:x}", sha2::Sha256::digest(&bytes))
    };
    let mut preview = match signet::pdf_preview::preview_loaded(&document, sha256, page, rect) {
        Ok(preview) => preview,
        Err(error) => {
            return ResultEnvelope::failure("document-preview", document_preview_error(error));
        }
    };
    let placement_units = preview
        .placement_rect_millionths
        .map(|rect| rect.map(|value| value as f64 / 1_000_000.0));
    let destination = preview_out.expect("caller guarantees the destination");
    match publish_preview_png(&bytes, page, placement_units, 1024, destination) {
        Ok(_) => {
            preview.rendering = "rasterized-with-unsigned-overlay";
            preview.persistent_write = true;
            preview.artifact_path = Some(destination.to_string_lossy().to_string());
            ResultEnvelope::success(
                "document-preview",
                ResultData::DocumentPreview(Box::new(preview)),
                DOCUMENT_PREVIEW_WARNINGS,
            )
        }
        Err(error) => {
            let kind = match error {
                PublishPreviewError::DestinationUnavailable => ErrorKind::OperationBlocked,
                _ => ErrorKind::InvalidInput,
            };
            let reason = match error {
                PublishPreviewError::InputUnsupported => "pdf-preview-input-unsupported",
                PublishPreviewError::InvalidPage => "invalid-preview-page",
                PublishPreviewError::RendererFailed => "pdf-preview-renderer-unavailable",
                PublishPreviewError::DestinationUnavailable => "destination-exists",
            };
            ResultEnvelope::failure(
                "document-preview",
                SemanticError::new(kind, reason, "Preview image not created."),
            )
        }
    }
}

fn document_preview_error(error: DocumentPreviewError) -> SemanticError {
    match error {
        DocumentPreviewError::Pdf(error) => pdf_error(error),
        error => SemanticError::new(ErrorKind::InvalidInput, error.reason(), "Invalid input."),
    }
}

fn pdf_sign_preview(
    path: PathBuf,
    output: String,
    certificate: String,
    page: Option<u32>,
    rect: Option<String>,
    json: bool,
) -> ExitCode {
    let expires = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as u32 + 900)
        .unwrap_or(0);
    let result = match signet::pdf_sign::preview_signing(
        &path,
        &output,
        &certificate,
        page,
        rect.as_deref(),
        expires,
    ) {
        Ok(preview) => ResultEnvelope::success(
            "pdf-sign-preview",
            ResultData::DocumentSignPreview(Box::new(preview)),
            PDF_SIGN_PREVIEW_WARNINGS,
        ),
        Err(error) => ResultEnvelope::failure("pdf-sign-preview", sign_preview_error(error)),
    };
    emit(result, json)
}

fn timestamp_execute_verb(plan: PathBuf, authorize: Option<String>, json: bool) -> ExitCode {
    use signet::timestamp_execute::{ExecuteError, execute_plan};
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0);
    let result = match std::fs::read_to_string(&plan) {
        Err(_) => ResultEnvelope::failure(
            "timestamp-execute",
            SemanticError::with_code(ErrorKind::InvalidInput, "plan-unreadable"),
        ),
        Ok(text) => match execute_plan(&text, authorize.as_deref(), now) {
            Ok(receipt) => ResultEnvelope::success(
                ResultData::TimestampExecute(Box::new(receipt)),
                &[],
            Err(error) => {
                let kind = match error {
                    ExecuteError::PlanUnreadable
                    | ExecuteError::PlanInvalid
                    | ExecuteError::PlanIncomplete => ErrorKind::InvalidInput,
                    ExecuteError::AuthorizationUnbound
                    | ExecuteError::AuthorizationMissing
                    | ExecuteError::AuthorizationMismatch
                    | ExecuteError::ApprovalInvalid
                    | ExecuteError::RegistryUnavailable => ErrorKind::MissingToken,
                    _ => ErrorKind::OperationBlocked,
                };
                ResultEnvelope::failure(
                    SemanticError::new(kind, error.reason(), "Timestamp execution failed."),
                )
            }
        },
    emit(result, json)

fn timestamp_approve_verb(plan: PathBuf, json: bool) -> ExitCode {
    use signet::timestamp_execute::approve_delegated;
    use std::io::IsTerminal;
    let fail = |reason: &'static str| {
        emit(
                "timestamp-approve",
                SemanticError::with_code(ErrorKind::OperationalFailure, reason),
            json,
    // Minting is a human act: piped invocation — how an agent would
    // call it — is authorization-unavailable before reading anything.
    if !std::io::stdin().is_terminal() {
        return fail("authorization-unavailable");
    let plan_text = match std::fs::read_to_string(&plan) {
        Ok(text) => text,
        Err(_) => return fail("plan-unreadable"),
    let registry = match signet::identity::catalog_dir() {
        Ok(directory) => directory,
        Err(_) => return fail("authorization-unavailable"),
    let mut prompt = |text: &str| -> Result<String, signet::timestamp_execute::ExecuteError> {
        eprintln!("{text}");
        let mut answer = String::new();
        std::io::stdin()
            .read_line(&mut answer)
            .map_err(|_| signet::timestamp_execute::ExecuteError::RegistryUnavailable)?;
        Ok(answer.trim_end().to_string())
    match approve_delegated(&plan_text, &registry, now, &mut prompt) {
        Ok(token) => emit(
            ResultEnvelope::success(
                ResultData::CryptoApprove {
                    token,
                    expires_epoch: now + signet::approvals::APPROVAL_TTL_SECONDS,
        Err(error) => fail(error.reason()),
fn timestamp_preview(
    path: PathBuf,
    output: Option<String>,
    profile: String,
    tsa_endpoint: String,
    authorized_tsas: Vec<String>,
    json: bool,
) -> ExitCode {
    let expires = std::time::SystemTime::now()
        .map(|duration| duration.as_secs() as u32 + 900)
    let result = match signet::timestamp_preview::preview_timestamp_with_authorization(
        &path,
        output.as_deref(),
        &profile,
        &tsa_endpoint,
        expires,
        &authorized_tsas,
    ) {
        Ok((preview, plan)) => {
            // The plan is the artifact execute consumes — publish it
            // atomically without overwrite, exactly the cert-export
            // precedent; a preview whose plan cannot persist fails
            // rather than pretending the ceremony is reachable.
            if let (Some(destination), Some(plan)) = (&output, &plan) {
                let canonical = serde_json::to_string(plan).unwrap_or_default();
                if signet::publish::publish_new_file(
                    std::path::Path::new(destination),
                    canonical.as_bytes(),
                .is_err()
                {
                    return emit(
                            "timestamp-preview",
                            SemanticError::with_code(
                                ErrorKind::InvalidInput,
                                "plan-out-publish-failed",
                    );
                ResultData::TimestampPreview(Box::new(preview)),
                TIMESTAMP_PREVIEW_WARNINGS,
        Err(error) => ResultEnvelope::failure(
            SemanticError::new(
                error.reason(),
                "Timestamp preview input is invalid.",
fn token_export(fixture: PathBuf, certificate: String, output: PathBuf, json: bool) -> ExitCode {
    use signet::token::ExportError;
    let result = match signet::token::export_fixture_certificate(&fixture, &certificate, &output) {
        Ok(report) => ResultEnvelope::success(
            "token-export-certificate",
            ResultData::TokenExport(Box::new(report)),
                ExportError::InvalidCriteria | ExportError::FixtureUnreadable => {
                    ErrorKind::InvalidInput
                ExportError::PublishUncertain => ErrorKind::Unknown,
                SemanticError::new(kind, error.reason(), "Certificate export failed."),
    };
    emit(result, json)
}

fn token_select(
    fixture: PathBuf,
    certificate: String,
    token: Option<String>,
    json: bool,
) -> ExitCode {
    use signet::token::{SelectionError, select_fixture};
    let result = match select_fixture(&fixture, &certificate, token.as_deref()) {
        Ok(report) => ResultEnvelope::success(
            "token-select",
            ResultData::TokenSelect(Box::new(report)),
            TOKEN_WARNINGS,
        ),
        Err(error) => {
            let semantic = match error {
                // Discovery failures keep their boundary/I-O/input semantics,
                // identical to token-list.
                SelectionError::Discovery(inner) => token_error(inner),
                other => {
                    let kind = match other {
                        SelectionError::InvalidCriteria => ErrorKind::InvalidInput,
                        _ => ErrorKind::OperationBlocked,
                    };
                    SemanticError::new(kind, other.reason(), "Token selection failed.")
                }
            };
            ResultEnvelope::failure("token-select", semantic)
        }
    };
    emit(result, json)
}

fn pdf_sign_execute(
    plan: PathBuf,
    authorize: Option<String>,
    fixture: Option<PathBuf>,
    json: bool,
) -> ExitCode {
    use signet::sign_execute::{ExecuteError, validate_execution};
    let result = match signet::sign_execute::read_plan_file(&plan) {
        Err(error) => ResultEnvelope::failure("pdf-sign-execute", plan_file_error(error)),
        Ok(text) => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_secs() as u32)
                .unwrap_or(0);
            match validate_execution(&text, authorize.as_deref(), fixture.as_deref(), now) {
                Ok(_report) => {
                    // Validation passed but no signing backend exists: the
                    // operation is blocked honestly, never a fabricated signature.
                    ResultEnvelope::failure(
                        "pdf-sign-execute",
                        SemanticError::new(
                            ErrorKind::OperationalFailure,
                            ExecuteError::SigningUnsupported.reason(),
                            "Live signing is unsupported in this environment.",
                        ),
                    )
                }
                Err(error) => ResultEnvelope::failure("pdf-sign-execute", execute_error(error)),
            }
        }
    };
    emit(result, json)
}

fn plan_file_error(error: signet::sign_execute::PlanFileError) -> SemanticError {
    use signet::sign_execute::PlanFileError::*;
    match error {
        Open(inner) => boundary_error(inner),
        TooLarge => SemanticError::with_code(ErrorKind::InvalidInput, "plan-too-large"),
        InvalidText => SemanticError::with_code(ErrorKind::InvalidInput, "invalid-plan"),
    }
}

fn execute_error(error: signet::sign_execute::ExecuteError) -> SemanticError {
    use signet::sign_execute::ExecuteError::*;
    if let Pdf(inner) = error {
        return pdf_error(inner);
    }
    let kind = match error {
        Plan(_) | UnsupportedOperation => ErrorKind::InvalidInput,
        MissingAuthorization | AuthorizationMismatch | CertificateUnresolved => {
            ErrorKind::MissingToken
        }
        _ => ErrorKind::OperationBlocked,
    };
    SemanticError::new(kind, error.reason(), "PDF signing execution failed.")
}

fn sign_preview_error(error: signet::pdf_sign::SignPreviewError) -> SemanticError {
    use signet::pdf_sign::SignPreviewError::*;
    if let Pdf(error) = error {
        return pdf_error(error);
    }
    let (kind, message) = match error {
        InvalidCertificate => (
            ErrorKind::InvalidInput,
            "Certificate fingerprint is invalid.",
        ),
        InvalidPlacement | InvalidPage | GeometryUnsupported | MissingPlacement
        | UnexpectedPlacement => (
            ErrorKind::InvalidInput,
            "Signature placement is invalid or unsupported.",
        ),
        Pdf(_) => unreachable!(),
    };
    SemanticError::new(kind, error.reason(), message)
}
fn read_plan_stdin() -> Result<String, SemanticError> {
    let mut bytes = Vec::new();
    std::io::stdin()
        .lock()
        .take(MAX_PLAN_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| SemanticError::canonical(ErrorKind::IoFailure))?;
    if bytes.len() > MAX_PLAN_BYTES {
        return Err(plan_error(PlanError::TooLarge));
    }
    String::from_utf8(bytes).map_err(|_| plan_error(PlanError::Invalid))
}

fn plan_error(error: PlanError) -> SemanticError {
    SemanticError::new(
        ErrorKind::InvalidInput,
        error.reason(),
        "Invalid reviewable plan.",
    )
}

fn parse_pdf_path(path: PathBuf, json: bool) -> ExitCode {
    let result = match parse_pdf_file(&path) {
        Ok(report) => ResultEnvelope::success(
            "pdf-parse-check",
            ResultData::PdfParse {
                byte_length: report.byte_length,
                limit_bytes: MAX_INPUT_BYTES,
            },
            PDF_PARSE_WARNINGS,
        ),
        Err(error) => ResultEnvelope::failure("pdf-parse-check", pdf_error(error)),
    };
    emit(result, json)
}

fn inspect_pdf_path(path: PathBuf, json: bool) -> ExitCode {
    emit(signet::envelopes::pdf_inspect_envelope(&path), json)
}

fn verify_pdf_path(
    path: PathBuf,
    anchor_paths: Vec<PathBuf>,
    crl_paths: Vec<PathBuf>,
    ocsp_paths: Vec<PathBuf>,
    online: bool,
    json: bool,
) -> ExitCode {
    let evidence = signet::envelopes::load_evidence(&anchor_paths, &crl_paths, &ocsp_paths);
    emit(
        signet::envelopes::pdf_verify_envelope(
            &path,
            &evidence.anchors,
            &evidence.crls,
            &evidence.ocsps,
            online,
        ),
        json,
    )
}

fn hash_error(error: HashError) -> SemanticError {
    let (kind, message) = match error {
        HashError::Open(error) => return boundary_error(error),
        HashError::InputTooLarge => (
            ErrorKind::InvalidInput,
            "Input exceeds the 64 MiB size limit.",
        ),
        HashError::InputChanged => (ErrorKind::IoFailure, "Input changed while reading."),
        _ => (ErrorKind::IoFailure, "Input hashing failed."),
    };
    SemanticError::new(kind, error.reason(), message)
}

fn token_auth(json: bool) -> ExitCode {
    use signet::auth::AuthReport;
    let result = match identity::catalog_dir() {
        Ok(dir) => {
            let mut port = signet::token_auth::RealAuthPort;
            match signet::auth::run(&dir, &mut port) {
                Ok(report) => match report {
                    AuthReport::SavedAndAuthenticated => {
                        ResultEnvelope::success("token-auth", ResultData::Empty, &[])
                    }
                    AuthReport::AuthenticatedNotStored => ResultEnvelope::success(
                        "token-auth",
                        ResultData::Empty,
                        &["pin-not-stored"],
                    ),
                    AuthReport::AuthenticatedNotPersisted => ResultEnvelope::failure(
                        "token-auth",
                        SemanticError::new(
                            ErrorKind::OperationalFailure,
                            "credential-not-persisted",
                            "The credential could not be persisted.",
                        ),
                    ),
                    AuthReport::Rejected => ResultEnvelope::failure(
                        "token-auth",
                        SemanticError::new(
                            ErrorKind::OperationBlocked,
                            "pin-rejected",
                            "The PIN was rejected; no retry or deletion occurred.",
                        ),
                    ),
                    AuthReport::LockedReport => ResultEnvelope::failure(
                        "token-auth",
                        SemanticError::new(
                            ErrorKind::OperationBlocked,
                            "token-locked",
                            "The token is locked.",
                        ),
                    ),
                    AuthReport::UnavailableReport => ResultEnvelope::failure(
                        "token-auth",
                        SemanticError::new(
                            ErrorKind::OperationBlocked,
                            "authentication-unavailable",
                            "Authentication is unavailable in this version.",
                        ),
                    ),
                    AuthReport::Cancelled => ResultEnvelope::failure(
                        "token-auth",
                        SemanticError::new(
                            ErrorKind::OperationBlocked,
                            "auth-cancelled",
                            "Authentication cancelled or incomplete.",
                        ),
                    ),
                    AuthReport::NoTokens => ResultEnvelope::failure(
                        "token-auth",
                        SemanticError::new(
                            ErrorKind::MissingToken,
                            "no-enrolled-tokens",
                            "No tokens are enrolled.",
                        ),
                    ),
                    AuthReport::VaultUnavailable => ResultEnvelope::failure(
                        "token-auth",
                        SemanticError::new(
                            ErrorKind::OperationalFailure,
                            "vault-unavailable",
                            "The private vault is unavailable.",
                        ),
                    ),
                },
                Err(error) => ResultEnvelope::failure("token-auth", catalog_error(error)),
            }
        }
        Err(error) => ResultEnvelope::failure("token-auth", catalog_error(error)),
    };
    emit(result, json)
}

fn identity_setup(json: bool) -> ExitCode {
    let result = match identity::catalog_dir().and_then(|dir| identity_ui::run(&dir)) {
        Ok(()) => ResultEnvelope::success("identity-setup", ResultData::Empty, &[]),
        Err(error) => ResultEnvelope::failure("identity-setup", catalog_error(error)),
    };
    emit(result, json)
}

fn catalog_error(error: CatalogError) -> SemanticError {
    let (kind, message) = match error {
        CatalogError::LocationUnavailable => (
            ErrorKind::OperationalFailure,
            "Identity catalog location unavailable.",
        ),
        CatalogError::InvalidName => (ErrorKind::InvalidInput, "Invalid identity name."),
        CatalogError::DuplicateName => (
            ErrorKind::InvalidInput,
            "Duplicate normalized identity name.",
        ),
        CatalogError::IdentityNotFound => (ErrorKind::InvalidInput, "Identity not found."),
        CatalogError::Busy => (ErrorKind::OperationBlocked, "Identity catalog busy."),
        CatalogError::Unavailable => (
            ErrorKind::OperationalFailure,
            "Identity catalog unavailable.",
        ),
        CatalogError::WriteUnknown => (
            ErrorKind::Unknown,
            "Identity catalog write outcome unknown.",
        ),
        CatalogError::ConsoleUnavailable => (
            ErrorKind::OperationalFailure,
            "Private local console unavailable.",
        ),
        CatalogError::OperationFailed => (
            ErrorKind::OperationalFailure,
            "Identity catalog operation failed.",
        ),
        CatalogError::Io => (
            ErrorKind::IoFailure,
            "Identity catalog input or output failed.",
        ),
    };
    SemanticError::new(kind, error.code(), message)
}

fn emit(result: ResultEnvelope, json: bool) -> ExitCode {
    let text = if json {
        result.render_json()
    } else {
        result.render_human()
    };
    let stdout = json || result.status() == Status::Success;
    let written = if stdout {
        writeln!(std::io::stdout().lock(), "{text}")
    } else {
        writeln!(std::io::stderr().lock(), "{text}")
    };
    if written.is_ok() {
        return ExitCode::from(result.exit_code());
    }
    let diagnostic = ResultEnvelope::failure("cli", SemanticError::canonical(ErrorKind::IoFailure));
    let _ = writeln!(std::io::stderr().lock(), "{}", diagnostic.render_human());
    ExitCode::from(6)
}
