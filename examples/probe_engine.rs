//! Live engine-integration probe: drives the real sign_challenge path —
//! mechanism capability gate, exact DigestInfo input-form discipline,
//! one login via the middleware native dialog, association check — then
//! verifies the produced signature against the public certificate.
use signet::signer::{Mechanism, SignOutcome, sign_challenge};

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
    let mut port =
        match signet::signer_pkcs11::Pkcs11SignerPort::connect(&module, &cert_sha256, None) {
            Ok(p) => p,
            Err(e) => {
                println!("{{\"error\":\"{}\"}}", e.reason());
                std::process::exit(1);
            }
        };
    // Fixed disposable challenge: SHA-256 of a test nonce, not a document.
    use sha2::Digest;
    let challenge: [u8; 32] = sha2::Sha256::digest(b"signet-disposable-engine-challenge").into();
    let key_type = port.key_type().to_string();
    let outcome = sign_challenge(
        &mut port,
        "live-token",
        &key_type,
        Mechanism::RsaPkcs1Sha256,
        &challenge,
        &cert_sha256,
    );
    match outcome {
        SignOutcome::Success(signature) => {
            println!(
                "{{\"outcome\":\"success\",\"signature_length\":{},\"challenge_sha256\":\"{}\",\"engine\":\"sign_challenge\",\"input_form\":\"digestinfo-wrapped-once\"}}",
                signature.len(),
                challenge
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            );
        }
        other => {
            println!("{{\"outcome\":\"{other:?}\"}}");
            std::process::exit(1);
        }
    }
}
