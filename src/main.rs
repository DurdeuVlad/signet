use std::{env, path::PathBuf, process::ExitCode};

use signet::{
    file_hash::{HashError, MAX_INPUT_BYTES, hash_bounded},
    local_boundary::{BoundaryError, ErrorClass, open_read_only},
};

fn main() -> ExitCode {
    let mut args = env::args_os();
    let _program = args.next();
    match (args.next(), args.next(), args.next(), args.next()) {
        (None, None, None, None) => {
            println!("Signet: local signing toolkit (foundation only). Use --help for details.");
            ExitCode::SUCCESS
        }
        (Some(arg), None, None, None) if arg == "--version" || arg == "-V" => {
            println!("signet {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        (Some(arg), None, None, None) if arg == "--help" || arg == "-h" => {
            println!(
                "Signet {}\n\nUsage: signet [--help | --version]\n       signet inspect-path PATH\n       signet file hash PATH\n\ninspect-path opens a file read-only without reading its contents. file hash reports SHA-256 and byte length for at most 64 MiB of ordinary file bytes; it is not PDF validation. Physical locality and OS-managed network activity are not verified. Signing and identity features are not implemented yet.",
                env!("CARGO_PKG_VERSION")
            );
            ExitCode::SUCCESS
        }
        (Some(command), Some(path), None, None) if command == "inspect-path" => {
            inspect_path(PathBuf::from(path))
        }
        (Some(file), Some(hash), Some(path), None) if file == "file" && hash == "hash" => {
            hash_path(PathBuf::from(path))
        }
        _ => {
            eprintln!("Unknown arguments. Use --help for usage.");
            ExitCode::FAILURE
        }
    }
}

fn inspect_path(path: PathBuf) -> ExitCode {
    match open_read_only(&path) {
        Ok(_file) => {
            println!(
                "operation=inspect-path\nstatus=supported\naccess=read-only\ncontents-read=false\nwarning=physical-locality-and-os-network-unverified"
            );
            ExitCode::SUCCESS
        }
        Err(error) => boundary_failure("inspect-path", error),
    }
}

fn hash_path(path: PathBuf) -> ExitCode {
    let mut file = match open_read_only(&path) {
        Ok(file) => file,
        Err(error) => return boundary_failure("file-hash", error),
    };
    match hash_bounded(&mut file, MAX_INPUT_BYTES) {
        Ok(fingerprint) => {
            println!(
                "operation=file-hash\nstatus=success\nsha256={}\nbyte-length={}\nlimit-bytes={}\npdf-validation=not-performed\nwarning=physical-locality-and-os-network-unverified",
                fingerprint.sha256, fingerprint.byte_length, MAX_INPUT_BYTES
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            let (status, code) = match error {
                HashError::InputTooLarge => ("invalid", 2),
                _ => ("failed", 6),
            };
            eprintln!(
                "operation=file-hash\nstatus={status}\nreason={}",
                error.reason()
            );
            ExitCode::from(code)
        }
    }
}

fn boundary_failure(operation: &str, error: BoundaryError) -> ExitCode {
    let (status, code) = match error.class {
        ErrorClass::Invalid => ("invalid", 2),
        ErrorClass::Blocked => ("blocked", 3),
        ErrorClass::Unsupported => ("unsupported", 6),
    };
    eprintln!(
        "operation={operation}\nstatus={status}\nreason={}",
        error.reason
    );
    ExitCode::from(code)
}
