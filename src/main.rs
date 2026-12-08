use std::{env, process::ExitCode};

fn main() -> ExitCode {
    match (env::args_os().nth(1), env::args_os().nth(2)) {
        (None, None) => {
            println!("Signet: local signing toolkit (foundation only). Use --help for details.");
            ExitCode::SUCCESS
        }
        (Some(arg), None) if arg == "--version" || arg == "-V" => {
            println!("signet {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        (Some(arg), None) if arg == "--help" || arg == "-h" => {
            println!(
                "Signet {}\n\nUsage: signet [--help | --version]\n\nSigning and identity features are not implemented yet.",
                env!("CARGO_PKG_VERSION")
            );
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("Unknown arguments. Use --help for usage.");
            ExitCode::FAILURE
        }
    }
}
