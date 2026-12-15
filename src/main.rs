use std::{
    env,
    ffi::{OsStr, OsString},
    io::{self, Read, Write},
    path::PathBuf,
    process::ExitCode,
};

use signet::{
    batch_execute::execute_batch,
    batch_journal::FileJournal,
    batch_preview::{
        BatchPreviewError, MAX_BATCH_MANIFEST_BYTES,
        parse_validated_manifest as parse_batch_manifest,
        preview_manifest as preview_batch_manifest,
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
const RENEWAL_INSTRUCTIONS_WARNINGS: &[&str] = &[
    "provider-instructions-not-verified-guidance",
    "renewal-status-not-requested-approved-or-issued",
];
const RENEWAL_PREVIEW_WARNINGS: &[&str] = &["eligibility-unknown-without-current-provider-rules"];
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
    BatchPreview,
    RenewalInstructions {
        online: bool,
    },
    RenewalPreview {
        certificate: PathBuf,
    },
    BatchExecute {
        plan: PathBuf,
        on_error_stop: bool,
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
    XmlPreview {
        input: PathBuf,
        operation: String,
        target_id: String,
        output: Option<PathBuf>,
        plan_out: Option<PathBuf>,
    },
    XmlExecute {
        plan: PathBuf,
    },
    McpServe,
    DoctorPreview {
        checks: Vec<LocalCheck>,
        targets: Vec<NetworkTarget>,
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
            Invocation::RenewalInstructions { online } => renewal_instructions(online, json),
            Invocation::RenewalPreview { certificate } => renewal_preview(&certificate, json),
            Invocation::BatchExecute {
                plan,
                on_error_stop,
            } => batch_execute(&plan, on_error_stop, json),
            Invocation::CryptoEncryptPreview { input, recipients } => {
                crypto_encrypt_preview(input, recipients, json)
            }
            Invocation::CryptoEncryptExecute {
                input,
                recipients,
                output,
            } => crypto_encrypt_execute(input, recipients, output, json),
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
            } => timestamp_preview(path, output, profile, tsa_endpoint, json),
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
            Invocation::XmlPreview {
                input,
                operation,
                target_id,
                output,
                plan_out,
            } => xml_preview(input, operation, target_id, output, plan_out, json),
            Invocation::XmlExecute { plan } => xml_execute(plan, json),
            Invocation::McpServe => mcp_serve(),
            Invocation::DoctorPreview { checks, targets } => emit(
                ResultEnvelope::success(
                    "doctor-preview",
                    ResultData::DoctorPreview(Box::new(diagnostics::preview(&checks, targets))),
                    DOCTOR_WARNINGS,
                ),
                json,
            ),
        },
        Err((result, json)) => emit(result, json),
    }
}

fn xml_read_bounded(path: &std::path::Path) -> Result<Vec<u8>, ResultEnvelope> {
    let bytes = std::fs::read(path).map_err(|_| {
        ResultEnvelope::failure(
            "xml",
            SemanticError::with_code(ErrorKind::IoFailure, "input-unreadable"),
        )
    })?;
    if bytes.len() > signet::xml_plan::MAX_XML_INPUT_BYTES {
        return Err(ResultEnvelope::failure(
            "xml",
            SemanticError::with_code(ErrorKind::IoFailure, "input-exceeds-bounds"),
        ));
    }
    Ok(bytes)
}

fn now_epoch() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn xml_fail(operation: &'static str, code: &'static str, json: bool) -> ExitCode {
    emit(
        ResultEnvelope::failure(
            operation,
            SemanticError::with_code(ErrorKind::OperationalFailure, code),
        ),
        json,
    )
}

fn xml_preview(
    input: PathBuf,
    operation: String,
    target_id: String,
    output: Option<PathBuf>,
    plan_out: Option<PathBuf>,
    json: bool,
) -> ExitCode {
    let bytes = match xml_read_bounded(&input) {
        Ok(b) => b,
        Err(e) => return emit(e, json),
    };
    if operation == "verify" {
        let result = match signet::xml_plan::preview_verify(&bytes, &target_id) {
            Ok(preview) => ResultEnvelope::success(
                "xml-preview",
                ResultData::XmlPreview(Box::new(preview)),
                XML_PREVIEW_WARNINGS,
            ),
            Err(_error) => ResultEnvelope::failure(
                "xml-preview",
                SemanticError::with_code(ErrorKind::OperationalFailure, "xml-operation-failed"),
            ),
        };
        return emit(result, json);
    }
    // sign preview: synthetic signer provides the certificate binding —
    // the mechanism-proof scope is explicit in every emitted fact
    let signer = match signet::cms_sign::SyntheticSigner::generate_persistent() {
        Ok(s) => s,
        Err(_) => {
            return xml_fail("xml-preview", "signer-unavailable", json);
        }
    };
    let cert = match signer.certificate_der() {
        Ok(c) => c,
        Err(_) => {
            return emit(
                ResultEnvelope::failure(
                    "xml-preview",
                    SemanticError::with_code(
                        ErrorKind::OperationalFailure,
                        "certificate-unavailable",
                    ),
                ),
                json,
            );
        }
    };
    let output_identity = output.as_ref().map(|p| p.to_string_lossy().to_string());
    let built = signet::xml_plan::preview_sign(
        &bytes,
        &target_id,
        &cert,
        input.to_string_lossy().to_string(),
        output_identity,
        now_epoch(),
    );
    let (preview, plan) = match built {
        Ok(pair) => pair,
        Err(_error) => {
            return xml_fail("xml-preview", "xml-operation-failed", json);
        }
    };
    if let Some(plan_path) = plan_out {
        let json_text = match signet::xml_plan::plan_to_json(&plan) {
            Ok(t) => t,
            Err(_error) => {
                return emit(
                    ResultEnvelope::failure(
                        "xml-preview",
                        SemanticError::with_code(
                            ErrorKind::OperationalFailure,
                            "xml-operation-failed",
                        ),
                    ),
                    json,
                );
            }
        };
        // no-overwrite publish — the plan is an authorization artifact
        if plan_path.exists() {
            return emit(
                ResultEnvelope::failure(
                    "xml-preview",
                    SemanticError::with_code(ErrorKind::OperationBlocked, "plan-output-exists"),
                ),
                json,
            );
        }
        if std::fs::write(&plan_path, json_text).is_err() {
            return emit(
                ResultEnvelope::failure(
                    "xml-preview",
                    SemanticError::with_code(ErrorKind::IoFailure, "plan-write-failed"),
                ),
                json,
            );
        }
    }
    emit(
        ResultEnvelope::success(
            "xml-preview",
            ResultData::XmlPreview(Box::new(preview)),
            XML_PREVIEW_WARNINGS,
        ),
        json,
    )
}

fn xml_execute(plan_path: PathBuf, json: bool) -> ExitCode {
    let text = match std::fs::read_to_string(&plan_path) {
        Ok(t) => t,
        Err(_) => {
            return emit(
                ResultEnvelope::failure(
                    "xml-execute",
                    SemanticError::with_code(ErrorKind::IoFailure, "plan-unreadable"),
                ),
                json,
            );
        }
    };
    let plan = match signet::xml_plan::plan_from_json(&text) {
        Ok(p) => p,
        Err(_error) => {
            return xml_fail("xml-execute", "xml-operation-failed", json);
        }
    };
    let input_path = std::path::PathBuf::from(&plan.input_identity);
    let bytes = match xml_read_bounded(&input_path) {
        Ok(b) => b,
        Err(e) => return emit(e, json),
    };
    if plan.operation == "verify" {
        let result = match signet::xml_verify::verify_enveloped(&bytes) {
            Ok(verification) => ResultEnvelope::success(
                "xml-execute",
                ResultData::XmlVerify(Box::new(verification)),
                XML_EXECUTE_WARNINGS,
            ),
            Err(_error) => ResultEnvelope::failure(
                "xml-execute",
                SemanticError::with_code(ErrorKind::OperationalFailure, "xml-operation-failed"),
            ),
        };
        return emit(result, json);
    }
    // sign execution: the certificate is the exact DER reviewed in the plan;
    // the signer rebuilds over the persistent synthetic key. revalidate_plan
    // proves plan-file integrity (embedded cert matches fingerprint binding);
    // post-sign self-verification proves the persistent key matches the cert —
    // key substitution fails before any output is written.
    let cert = match signet::xml_plan::plan_certificate_der(&plan) {
        Ok(c) => c,
        Err(_error) => {
            return xml_fail("xml-execute", "xml-operation-failed", json);
        }
    };
    if let Err(_error) = signet::xml_plan::revalidate_plan(&plan, &bytes, &cert, now_epoch()) {
        return xml_fail("xml-execute", "xml-operation-failed", json);
    }
    let signer = match signet::cms_sign::SyntheticSigner::persistent_with_certificate(&cert) {
        Ok(s) => s,
        Err(_) => {
            return xml_fail("xml-execute", "signer-unavailable", json);
        }
    };
    let signed = match signet::xml_sign::sign_enveloped(&bytes, &plan.target_id, &signer) {
        Ok(s) => s,
        Err(_error) => {
            return xml_fail("xml-execute", "xml-operation-failed", json);
        }
    };
    // self-verify before publishing: key/cert mismatch fails closed here
    match signet::xml_verify::verify_enveloped(&signed) {
        Ok(v) if v.digest_matches && v.signature_valid => {}
        _ => {
            return xml_fail("xml-execute", "xml-operation-failed", json);
        }
    }
    let output_identity = match &plan.output_identity {
        Some(o) => o.clone(),
        None => {
            return xml_fail("xml-execute", "output-unspecified", json);
        }
    };
    let output_path = std::path::PathBuf::from(&output_identity);
    if output_path.exists() {
        return emit(
            ResultEnvelope::failure(
                "xml-execute",
                SemanticError::with_code(ErrorKind::OperationBlocked, "xml-plan-output-exists"),
            ),
            json,
        );
    }
    if std::fs::write(&output_path, &signed).is_err() {
        return emit(
            ResultEnvelope::failure(
                "xml-execute",
                SemanticError::with_code(ErrorKind::IoFailure, "output-write-failed"),
            ),
            json,
        );
    }
    emit(
        ResultEnvelope::success(
            "xml-execute",
            ResultData::XmlSignExecute {
                output_identity,
                byte_length: signed.len() as u64,
            },
            XML_EXECUTE_WARNINGS,
        ),
        json,
    )
}

const XML_PREVIEW_WARNINGS: &[&str] = &[
    "mechanism-proof-only-no-recipient-profile",
    "preview-not-a-signature-or-authorization",
    "trust-never-implied-by-cryptographic-validity",
];
const XML_EXECUTE_WARNINGS: &[&str] = &[
    "mechanism-proof-only-no-recipient-profile",
    "trust-never-implied-by-cryptographic-validity",
];

#[allow(clippy::result_large_err)] // the envelope is the CLI output boundary; error-path size is irrelevant
fn parse_args(args: Vec<OsString>) -> Result<(Invocation, bool), (ResultEnvelope, bool)> {
    let json_count = args
        .iter()
        .filter(|arg| arg.as_os_str() == OsStr::new("--json"))
        .count();
    let json = json_count > 0;
    let invalid = |operation: &'static str| {
        (
            ResultEnvelope::failure(
                operation,
                SemanticError::new(
                    ErrorKind::InvalidInput,
                    "invalid-arguments",
                    "Unsupported command line.",
                ),
            ),
            json,
        )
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
            && ((positional.first().map(|a| a.as_os_str()) == Some(OsStr::new("pdf"))
                && positional.get(1).map(|a| a.as_os_str())
                    == Some(OsStr::new("verify-integrity")))
                || (positional.first().map(|a| a.as_os_str()) == Some(OsStr::new("renewal"))
                    && positional.get(1).map(|a| a.as_os_str())
                        == Some(OsStr::new("instructions"))))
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
    let renewal = first == Some(OsStr::new("renewal"));
    let renewal_instructions_command = renewal && subcommand == Some(OsStr::new("instructions"));
    let renewal_preview_command = renewal && subcommand == Some(OsStr::new("preview"));
    let batch_execute_command = batch && subcommand == Some(OsStr::new("execute"));
    let token_list = first == Some(OsStr::new("token")) && subcommand == Some(OsStr::new("list"));
    let doctor = first == Some(OsStr::new("doctor"));
    let crypto = first == Some(OsStr::new("crypto"));
    let crypto_encrypt_preview = crypto && subcommand == Some(OsStr::new("encrypt-preview"));
    let crypto_encrypt_execute = crypto && subcommand == Some(OsStr::new("encrypt-execute"));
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
    } else if renewal_instructions_command {
        "renewal-instructions"
    } else if renewal_preview_command {
        "renewal-preview"
    } else if batch_execute_command {
        "batch-execute"
    } else if crypto_encrypt_preview {
        "crypto-encrypt-preview"
    } else if crypto_encrypt_execute {
        "crypto-encrypt-execute"
    } else if document_preview_command {
        "document-preview"
    } else if token_list {
        "token-list"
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
    if positional.len() == 2 && renewal_instructions_command {
        return Ok((Invocation::RenewalInstructions { online }, json));
    }
    if renewal_preview_command {
        let mut certificate: Option<PathBuf> = None;
        let mut index = 2;
        while index < positional.len() {
            if positional[index].as_os_str() == OsStr::new("--certificate")
                && index + 1 < positional.len()
            {
                certificate = Some(PathBuf::from(positional[index + 1].as_os_str()));
                index += 2;
            } else {
                index += 1;
            }
        }
        if let Some(certificate) = certificate {
            return Ok((Invocation::RenewalPreview { certificate }, json));
        }
    }
    if batch_execute_command {
        let mut plan: Option<PathBuf> = None;
        let mut on_error_stop = true;
        let mut index = 2;
        while index < positional.len() {
            let arg = positional[index].as_os_str();
            if arg == OsStr::new("--plan") && index + 1 < positional.len() {
                plan = Some(PathBuf::from(positional[index + 1].as_os_str()));
                index += 2;
            } else if arg == OsStr::new("--on-error") && index + 1 < positional.len() {
                on_error_stop = positional[index + 1] != *OsStr::new("continue");
                index += 2;
            } else {
                index += 1;
            }
        }
        if let Some(plan) = plan {
            return Ok((
                Invocation::BatchExecute {
                    plan,
                    on_error_stop,
                },
                json,
            ));
        }
    }
    if crypto_encrypt_preview || crypto_encrypt_execute {
        let operation = if crypto_encrypt_execute {
            "crypto-encrypt-execute"
        } else {
            "crypto-encrypt-preview"
        };
        return parse_crypto_encrypt(&positional[2..], crypto_encrypt_execute)
            .map(|invocation| (invocation, json))
            .ok_or_else(|| invalid(operation));
    }
    let xml_cmd = first == Some(OsStr::new("xml"));
    if xml_cmd && subcommand == Some(OsStr::new("preview")) {
        return parse_xml_preview(&positional[2..])
            .map(|invocation| (invocation, json))
            .ok_or_else(|| invalid("xml-preview"));
    }
    if xml_cmd && subcommand == Some(OsStr::new("execute")) {
        return parse_xml_execute(&positional[2..])
            .map(|invocation| (invocation, json))
            .ok_or_else(|| invalid("xml-execute"));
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

fn parse_timestamp_preview(args: &[OsString]) -> Option<Invocation> {
    // INPUT --profile P --tsa URL [--output O] â€” flag pairs in any order,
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
            _ => return None,
        }
        index += 2;
    }
    Some(Invocation::TimestampPreview {
        path: PathBuf::from(input.as_os_str()),
        output,
        profile: profile?,
        tsa_endpoint: tsa?,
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

fn parse_xml_preview(args: &[OsString]) -> Option<Invocation> {
    let mut input = None;
    let mut operation = None;
    let mut target_id = None;
    let mut output = None;
    let mut plan_out = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let text = arg.as_os_str();
        if text == "--operation" {
            operation = Some(iter.next()?.to_string_lossy().to_string());
        } else if text == "--target-id" {
            target_id = Some(iter.next()?.to_string_lossy().to_string());
        } else if text == "--output" {
            output = Some(PathBuf::from(iter.next()?));
        } else if text == "--plan-out" {
            plan_out = Some(PathBuf::from(iter.next()?));
        } else if input.is_none() && !text.to_string_lossy().starts_with("--") {
            input = Some(PathBuf::from(arg));
        } else {
            return None;
        }
    }
    let operation = operation?;
    if operation != "sign" && operation != "verify" {
        return None;
    }
    Some(Invocation::XmlPreview {
        input: input?,
        operation,
        target_id: target_id?,
        output,
        plan_out,
    })
}

fn parse_xml_execute(args: &[OsString]) -> Option<Invocation> {
    if args.len() == 2 && args[0].as_os_str() == OsStr::new("--plan") {
        return Some(Invocation::XmlExecute {
            plan: PathBuf::from(&args[1]),
        });
    }
    None
}

fn parse_document_preview(args: &[OsString]) -> Option<Invocation> {
    // input --page N [--rect X,Y,W,H] [--preview-out PATH] â€” flag pairs in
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
        // here â€” execution never encrypts for a problematic recipient.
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

fn batch_execute(plan_path: &std::path::Path, on_error_stop: bool, json: bool) -> ExitCode {
    let result = match std::fs::read_to_string(plan_path) {
        Err(_) => ResultEnvelope::failure(
            "batch-execute",
            SemanticError::with_code(ErrorKind::IoFailure, "batch-plan-unreadable"),
        ),
        Ok(text) => match parse_batch_manifest(&text) {
            Err(error) => ResultEnvelope::failure("batch-execute", batch_preview_error(error)),
            Ok(manifest) => {
                let journal_path = plan_path.with_extension("journal");
                match FileJournal::open(&journal_path) {
                    Err(_) => ResultEnvelope::failure(
                        "batch-execute",
                        SemanticError::with_code(ErrorKind::IoFailure, "batch-journal-unavailable"),
                    ),
                    Ok(mut journal) => {
                        match signet::cms_sign::SyntheticSigner::generate_persistent() {
                            Err(_) => ResultEnvelope::failure(
                                "batch-execute",
                                SemanticError::with_code(
                                    ErrorKind::OperationalFailure,
                                    "batch-signer-unavailable",
                                ),
                            ),
                            Ok(signer) => {
                                let execution =
                                    execute_batch(&manifest, &mut journal, &signer, on_error_stop);
                                let data = ResultData::BatchExecution(Box::new(execution));
                                if matches!(&data, ResultData::BatchExecution(exec) if exec.aggregate == "complete")
                                {
                                    ResultEnvelope::success("batch-execute", data, &[])
                                } else {
                                    ResultEnvelope::failure_with_data(
                                        "batch-execute",
                                        data,
                                        &[],
                                        SemanticError::with_code(
                                            ErrorKind::BatchPartial,
                                            "batch-execution-incomplete",
                                        ),
                                    )
                                }
                            }
                        }
                    }
                }
            }
        },
    };
    emit(result, json)
}

fn renewal_instructions(online: bool, json: bool) -> ExitCode {
    // Honest provenance model: no verified provider guidance has ever been
    // retrieved and verified by this application, so nothing is presented
    // as current instructions. The source-of-truth pointer is the official
    // origin itself; retrieval date is never; staleness is always.
    let endpoint_disclosed = online;
    let retrieval = if online {
        // The fetch machinery refuses HTTPS by design — the honest
        // capability boundary is reported, never simulated success.
        "https-unsupported-by-fetch-machinery"
    } else {
        "not-requested"
    };
    let display = signet::renewal_handoff::InstructionsDisplay {
        provider_source_url: signet::renewal_handoff::PROVIDER_ORIGIN,
        verified_guidance_available: false,
        retrieval_date: "never",
        stale_information: true,
        verify_at_source: true,
        endpoint_disclosed,
        online_lookup: retrieval,
        nothing_sensitive_sent: true,
    };
    let result = ResultEnvelope::success(
        "renewal-instructions",
        ResultData::RenewalInstructions(Box::new(display)),
        RENEWAL_INSTRUCTIONS_WARNINGS,
    );
    emit(result, json)
}

fn renewal_preview(certificate_path: &std::path::Path, json: bool) -> ExitCode {
    let result = match std::fs::read(certificate_path) {
        Err(_) => ResultEnvelope::failure(
            "renewal-preview",
            SemanticError::with_code(ErrorKind::IoFailure, "certificate-unreadable"),
        ),
        Ok(der) => {
            // Offline by construction: provider rules are never fetched in
            // preview, so eligibility is honestly unknown — a local status
            // implies nothing about renewal approval, payment or issuance.
            match signet::renewal_preview::preview_renewal(
                &der,
                now_epoch() as i64,
                &signet::renewal_preview::ProviderRules::Unavailable,
            ) {
                Err(error) => ResultEnvelope::failure(
                    "renewal-preview",
                    SemanticError::with_code(ErrorKind::InvalidInput, error.reason()),
                ),
                Ok(preview) => ResultEnvelope::success(
                    "renewal-preview",
                    ResultData::RenewalPreview(Box::new(preview)),
                    RENEWAL_PREVIEW_WARNINGS,
                ),
            }
        }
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

fn timestamp_preview(
    path: PathBuf,
    output: Option<String>,
    profile: String,
    tsa_endpoint: String,
    json: bool,
) -> ExitCode {
    let expires = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as u32 + 900)
        .unwrap_or(0);
    let result = match signet::timestamp_preview::preview_timestamp(
        &path,
        output.as_deref(),
        &profile,
        &tsa_endpoint,
        expires,
    ) {
        Ok((preview, _plan)) => ResultEnvelope::success(
            "timestamp-preview",
            ResultData::TimestampPreview(Box::new(preview)),
            TIMESTAMP_PREVIEW_WARNINGS,
        ),
        Err(error) => ResultEnvelope::failure(
            "timestamp-preview",
            SemanticError::new(
                ErrorKind::InvalidInput,
                error.reason(),
                "Timestamp preview input is invalid.",
            ),
        ),
    };
    emit(result, json)
}

fn token_export(fixture: PathBuf, certificate: String, output: PathBuf, json: bool) -> ExitCode {
    use signet::token::ExportError;
    let result = match signet::token::export_fixture_certificate(&fixture, &certificate, &output) {
        Ok(report) => ResultEnvelope::success(
            "token-export-certificate",
            ResultData::TokenExport(Box::new(report)),
            &[],
        ),
        Err(error) => {
            let kind = match error {
                ExportError::InvalidCriteria | ExportError::FixtureUnreadable => {
                    ErrorKind::InvalidInput
                }
                ExportError::PublishUncertain => ErrorKind::Unknown,
                _ => ErrorKind::OperationBlocked,
            };
            ResultEnvelope::failure(
                "token-export-certificate",
                SemanticError::new(kind, error.reason(), "Certificate export failed."),
            )
        }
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
