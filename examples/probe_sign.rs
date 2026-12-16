//! Native-dialog live signing probe: login with a NULL PIN so the SafeNet
//! middleware's own GUI dialog collects the PIN — it never enters this
//! process. Disposable fixed payload, cryptographic association proof.
fn main() {
    let cert_sha256 = std::env::args()
        .nth(1)
        .expect("certificate sha256 argument");
    let module = match signet::pkcs11_discovery::resolve_module_path() {
        Ok(p) => p,
        Err(e) => {
            println!("{{\"error\":\"{}\"}}", e.reason());
            std::process::exit(1);
        }
    };
    let payload = b"signet-disposable-live-test-payload-not-a-document";
    match signet::pkcs11_signing::sign_with_certificate(&module, &cert_sha256, payload, None) {
        Ok(report) => println!("{}", serde_json::to_string_pretty(&report).unwrap()),
        Err(error) => {
            println!("{{\"error\": \"{}\"}}", error.reason());
            std::process::exit(1);
        }
    }
}
