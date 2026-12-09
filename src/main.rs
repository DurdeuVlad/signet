use std::{env, path::PathBuf, process::ExitCode};

use signet::local_boundary::{ErrorClass, open_read_only};

fn main() -> ExitCode {
    let mut args = env::args_os();
    let _program = args.next();
    match (args.next(), args.next(), args.next()) {
        (None, None, None) => {
            println!("Signet: local signing toolkit (foundation only). Use --help for details.");
            ExitCode::SUCCESS
        }
        (Some(arg), None, None) if arg == "--version" || arg == "-V" => {
            println!("signet {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        (Some(arg), None, None) if arg == "--help" || arg == "-h" => {
            println!(
                "Signet {}\n\nUsage: signet [--help | --version]\n       signet inspect-path PATH\n\ninspect-path opens a file read-only without reading its contents. Physical locality and OS-managed network activity are not verified. Signing and identity features are not implemented yet.",
                env!("CARGO_PKG_VERSION")
            );
            ExitCode::SUCCESS
        }
        (Some(command), Some(path), None) if command == "inspect-path" => {
            inspect_path(PathBuf::from(path))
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
        Err(error) => {
            let (status, code) = match error.class {
                ErrorClass::Invalid => ("invalid", 2),
                ErrorClass::Blocked => ("blocked", 3),
                ErrorClass::Unsupported => ("unsupported", 6),
            };
            eprintln!(
                "operation=inspect-path\nstatus={status}\nreason={}",
                error.reason
            );
            ExitCode::from(code)
        }
    }
}
