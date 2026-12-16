//! Read-only live certificate enumeration probe.
fn main() {
    let path = match signet::pkcs11_discovery::resolve_module_path() {
        Ok(p) => p,
        Err(e) => {
            println!("{{\"error\":\"{}\"}}", e.reason());
            std::process::exit(1);
        }
    };
    match signet::pkcs11_discovery::enumerate_certificates(&path) {
        Ok(report) => println!("{}", serde_json::to_string_pretty(&report).unwrap()),
        Err(error) => {
            println!("{{\"error\": \"{}\"}}", error.reason());
            std::process::exit(1);
        }
    }
}
