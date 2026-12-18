//! Live disposable-PDF signing probe: signs a clearly marked synthetic
//! PDF with the real token (PIN via the middleware native dialog — never
//! in-process), writes it locally, then verifies through the independent
//! verification pipeline. Output artifacts stay local; evidence is
//! fingerprints and outcomes only.
use sha2::{Digest, Sha256};

fn main() {
    let cert_sha256 = std::env::args().nth(1).expect("certificate sha256");
    let out_dir = std::env::args().nth(2).expect("output directory");
    let module = match signet::pkcs11_discovery::resolve_module_path() {
        Ok(p) => p,
        Err(e) => {
            println!("{{\"error\":\"{}\"}}", e.reason());
            std::process::exit(1);
        }
    };
    // Certificate DER is public material — read it from the token for the
    // exact certificate the fingerprint selects.
    let enum_report = match signet::pkcs11_discovery::enumerate_certificates(&module) {
        Ok(r) => r,
        Err(e) => {
            println!("{{\"error\":\"{}\"}}", e.reason());
            std::process::exit(1);
        }
    };
    if !enum_report
        .certificates
        .iter()
        .any(|c| c.certificate_sha256 == cert_sha256)
    {
        println!("{{\"error\":\"certificate-not-found\"}}");
        std::process::exit(1);
    }
    let mut port =
        match signet::signer_pkcs11::Pkcs11SignerPort::connect(&module, &cert_sha256, None) {
            Ok(p) => p,
            Err(e) => {
                println!("{{\"error\":\"{}\"}}", e.reason());
                std::process::exit(1);
            }
        };
    // Certificate DER bytes must come from the token objects — but the
    // port does not expose them. Use the Windows certificate store copy:
    // identical public bytes bridged by the middleware.
    let cert_der = match current_user_certificate_der(&cert_sha256) {
        Some(der) => der,
        None => {
            println!("{{\"error\":\"certificate-der-unavailable\"}}");
            std::process::exit(1);
        }
    };
    // Clearly marked disposable document — never a real form.
    let pdf = build_disposable_pdf();
    let field = "SignetDisposableProbe-1";
    let signed = match signet::sign_perform::sign_pdf_bytes_token(
        &pdf,
        field,
        &mut port,
        &cert_der,
        &cert_sha256,
    ) {
        Ok(bytes) => bytes,
        Err(e) => {
            println!("{{\"error\":\"signing-{:?}\"}}", e);
            std::process::exit(1);
        }
    };
    let out_path = std::path::Path::new(&out_dir).join("disposable-token-signed.pdf");
    std::fs::write(&out_path, &signed).expect("write output");
    let report = signet::pdf_verify::verify_path(&out_path, &[], &[], &[]).expect("verify runs");
    let sig = &report.signatures[0];
    println!(
        "{{\"outcome\":\"signed\",\"integrity\":\"{}\",\"coverage\":\"{}\",\"certificate_path\":\"{}\",\"revocation\":\"{}\",\"output\":\"disposable-token-signed.pdf\"}}",
        sig.integrity, sig.coverage, sig.certificate_path, sig.revocation
    );
}

fn build_disposable_pdf() -> Vec<u8> {
    use std::io::Write;
    let objects: Vec<Vec<u8>> = vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>".to_vec(),
    ];
    let mut pdf = b"%PDF-1.3\n".to_vec();
    let mut offsets = Vec::new();
    for (index, body) in objects.iter().enumerate() {
        offsets.push(pdf.len());
        writeln!(pdf, "{} 0 obj", index + 1).unwrap();
        pdf.extend_from_slice(body);
        pdf.extend_from_slice(b"\nendobj\n");
    }
    let xref = pdf.len();
    write!(pdf, "xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).unwrap();
    for offset in offsets {
        writeln!(pdf, "{offset:010} 00000 n ").unwrap();
    }
    write!(
        pdf,
        "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
        objects.len() + 1
    )
    .unwrap();
    pdf
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Fetch the DER bytes of exactly the certificate whose SHA-256 matches,
/// from the token's public objects. Read-only, no login — certificate
/// objects are public.
/// Same retrieval through the Windows certificate store — the middleware
/// bridges the identical public bytes there. Used when the token object
/// read is unavailable.
fn current_user_certificate_der(certificate_sha256: &str) -> Option<Vec<u8>> {
    use windows_sys::Win32::Security::Cryptography::{
        CERT_SYSTEM_STORE_CURRENT_USER, CertCloseStore, CertEnumCertificatesInStore, CertOpenStore,
    };
    let store_name: Vec<u16> = "My".encode_utf16().chain(std::iter::once(0)).collect();
    let store = unsafe {
        CertOpenStore(
            windows_sys::Win32::Security::Cryptography::CERT_STORE_PROV_SYSTEM_W as *mut _,
            0,
            0,
            CERT_SYSTEM_STORE_CURRENT_USER,
            store_name.as_ptr() as *mut _,
        )
    };
    if store.is_null() {
        return None;
    }
    let mut context = std::ptr::null_mut();
    let mut found = None;
    loop {
        context = unsafe { CertEnumCertificatesInStore(store, context) };
        if context.is_null() {
            break;
        }
        let cert = unsafe { &*context };
        let der = unsafe {
            std::slice::from_raw_parts(cert.pbCertEncoded, cert.cbCertEncoded as usize).to_vec()
        };
        if sha256_hex(&der) == certificate_sha256 {
            found = Some(der);
            break;
        }
    }
    unsafe {
        CertCloseStore(store, 0);
    }
    found
}
