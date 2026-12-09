use std::{
    env,
    ffi::{OsStr, OsString},
    io::Write,
    path::PathBuf,
    process::ExitCode,
};

use signet::{
    identity::{self, CatalogError},
    identity_ui,
    local_boundary::{BoundaryError, ErrorClass, open_read_only},
    result::{ErrorKind, ResultData, ResultEnvelope, SemanticError, Status},
};

const INSPECT_WARNINGS: &[&str] = &["physical-locality-and-os-network-unverified"];
const IDENTITY_WARNINGS: &[&str] = &["catalog-hints-not-authorization"];

enum Invocation {
    Help,
    Version,
    InspectPath(PathBuf),
    IdentityList,
    IdentitySetup,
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
            Invocation::IdentityList => identity_list(json),
            Invocation::IdentitySetup => identity_setup(json),
        },
        Err((result, json)) => emit(result, json),
    }
}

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

    let positional: Vec<OsString> = args
        .into_iter()
        .filter(|arg| arg.as_os_str() != OsStr::new("--json"))
        .collect();
    let first = positional.first().map(|arg| arg.as_os_str());
    let inspect = first == Some(OsStr::new("inspect-path"));
    let operation = if inspect { "inspect-path" } else { "cli" };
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
    if positional.len() == 2 && first == Some(OsStr::new("identity")) {
        return match positional[1].as_os_str() {
            command if command == OsStr::new("list") => Ok((Invocation::IdentityList, json)),
            command if command == OsStr::new("setup") => Ok((Invocation::IdentitySetup, json)),
            _ => Err(invalid(operation)),
        };
    }
    Err(invalid(operation))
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

fn boundary_error(error: BoundaryError) -> SemanticError {
    let (kind, message) = match error.class {
        ErrorClass::Invalid => (ErrorKind::InvalidInput, "Invalid input path."),
        ErrorClass::Blocked => (ErrorKind::OperationBlocked, "Path blocked."),
        ErrorClass::Unsupported => (ErrorKind::OperationalFailure, "Inspection unsupported."),
    };
    SemanticError::new(kind, error.reason, message)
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
