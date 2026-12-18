//! Read-only live discovery probe: enumerates tokens through the SafeNet
//! module and prints the redacted report. Never logs in, never touches
//! private objects — safe to run with a live token.

fn main() {
    match signet::pkcs11_discovery::discover() {
        Ok(report) => {
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
        }
        Err(error) => {
            println!("{{\"error\": \"{}\"}}", error.reason());
            std::process::exit(1);
        }
    }
}
