//! PKCS#11 session login and signing machinery (08.03): one interactive
//! login attempt per invocation — never retried automatically, never
//! stored by this module. The PIN arrives through the caller's private
//! local input path and is zeroized on drop by the cryptoki AuthPin type;
//! it never appears in logs, results or errors. Signing proves the
//! certificate/key association cryptographically: the signature verifies
//! against the public certificate or the operation fails honestly.

#![cfg(windows)]

use sha2::{Digest, Sha256};
use std::path::Path;

use cryptoki::object::{Attribute, AttributeType, ObjectClass};
use cryptoki::session::UserType;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SigningError {
    ModuleLoadFailed,
    TokenNotFound,
    TokenChanged,
    /// No certificate matches the requested selector.
    CertificateNotFound,
    /// More than one certificate matches — the caller must disambiguate;
    /// never choose silently.
    CertificateAmbiguous,
    /// No private key object carries the certificate's CKA_ID — the
    /// association cannot be proven, so signing refuses rather than guess.
    KeyAssociationUnknown,
    /// The requested mechanism is not in the token's capability list.
    MechanismUnsupported,
    /// Login failed — wrong PIN, locked token or any other cause. Never
    /// retried automatically; the exact CKR is not dissected into logs.
    LoginFailed,
    /// The signing operation itself failed.
    SigningFailed,
    /// The produced signature does not verify against the certificate —
    /// association unproven, reported honestly rather than claimed.
    AssociationUnproven,
}

impl SigningError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::ModuleLoadFailed => "module-load-failed",
            Self::TokenNotFound => "token-not-found",
            Self::TokenChanged => "token-changed",
            Self::CertificateNotFound => "certificate-not-found",
            Self::CertificateAmbiguous => "certificate-ambiguous",
            Self::KeyAssociationUnknown => "key-association-unknown",
            Self::MechanismUnsupported => "mechanism-unsupported",
            Self::LoginFailed => "login-failed",
            Self::SigningFailed => "signing-failed",
            Self::AssociationUnproven => "association-unproven",
        }
    }
}

/// The redacted signing outcome: proof artifacts only. The payload is a
/// fixed test nonce chosen by the caller, the signature verifies — the
/// report carries fingerprints and structural facts, never the PIN, key
/// handles or personal certificate content.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct SigningReport {
    pub certificate_sha256: String,
    pub mechanism: &'static str,
    pub payload_sha256: String,
    pub signature_sha256: String,
    pub signature_length: usize,
    /// Cryptographic proof outcome: the signature verifies against the
    /// public certificate — the association is proven, not assumed.
    pub association_proven: bool,
    /// Honesty pins: revocation and trust are unchecked; a valid signature
    /// is integrity evidence only, never trust evidence.
    pub revocation_checked: bool,
    pub trust_note: &'static str,
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Sign `payload` with the private key associated to the certificate
/// selected by SHA-256 fingerprint, using CKM_SHA256_RSA_PKCS — the token
/// hashes internally, so no double hashing is possible by construction.
/// Exactly one login attempt is made with the supplied PIN. The
/// association is proven cryptographically before success is reported.
pub fn sign_with_certificate(
    module_path: &Path,
    certificate_sha256: &str,
    payload: &[u8],
    pin: Option<&str>,
) -> Result<SigningReport, SigningError> {
    let context =
        cryptoki::context::Pkcs11::new(module_path).map_err(|_| SigningError::ModuleLoadFailed)?;
    context
        .initialize(cryptoki::context::CInitializeArgs::new(
            cryptoki::context::CInitializeFlags::OS_LOCKING_OK,
        ))
        .map_err(|_| SigningError::ModuleLoadFailed)?;
    let slots = context
        .get_slots_with_token()
        .map_err(|_| SigningError::ModuleLoadFailed)?;
    if slots.is_empty() {
        return Err(SigningError::TokenNotFound);
    }

    // Locate exactly one certificate matching the selector across all
    // tokens; ambiguity fails rather than chooses.
    let mut found: Option<(cryptoki::slot::Slot, Vec<u8>, Vec<u8>)> = None;
    for slot in &slots {
        let session = context
            .open_ro_session(*slot)
            .map_err(|_| SigningError::TokenChanged)?;
        let handles = session
            .find_objects(&[Attribute::Class(ObjectClass::CERTIFICATE)])
            .map_err(|_| SigningError::TokenChanged)?;
        for handle in handles {
            let attributes = session
                .get_attributes(handle, &[AttributeType::Value, AttributeType::Id])
                .map_err(|_| SigningError::TokenChanged)?;
            let mut der: Option<Vec<u8>> = None;
            let mut cka_id: Option<Vec<u8>> = None;
            for attribute in attributes {
                match attribute {
                    Attribute::Value(bytes) => der = Some(bytes),
                    Attribute::Id(bytes) => cka_id = Some(bytes),
                    _ => {}
                }
            }
            if let (Some(der), Some(cka_id)) = (der, cka_id)
                && sha256_hex(&der) == certificate_sha256
            {
                if found.is_some() {
                    return Err(SigningError::CertificateAmbiguous);
                }
                found = Some((*slot, der, cka_id));
            }
        }
    }
    let Some((slot, certificate_der, cka_id)) = found else {
        return Err(SigningError::CertificateNotFound);
    };
    if cka_id.is_empty() {
        return Err(SigningError::KeyAssociationUnknown);
    }

    // Mechanism capability gate: CKM_SHA256_RSA_PKCS must be advertised by
    // the token — never assumed.
    let mechanisms = context
        .get_mechanism_list(slot)
        .map_err(|_| SigningError::TokenChanged)?;
    if !mechanisms.contains(&cryptoki::mechanism::MechanismType::SHA256_RSA_PKCS) {
        return Err(SigningError::MechanismUnsupported);
    }

    // Exactly one login attempt — never retried, never stored here.
    let session = context
        .open_rw_session(slot)
        .map_err(|_| SigningError::TokenChanged)?;
    let auth_pin =
        pin.map(|value| cryptoki::types::AuthPin::new(value.to_string().into_boxed_str()));
    session
        .login(UserType::User, auth_pin.as_ref())
        .map_err(|_| SigningError::LoginFailed)?;

    // Locate the private key object carrying the certificate's CKA_ID.
    let key_handles = session
        .find_objects(&[
            Attribute::Class(ObjectClass::PRIVATE_KEY),
            Attribute::Id(cka_id.clone()),
        ])
        .map_err(|_| SigningError::TokenChanged)?;
    if key_handles.len() != 1 {
        return Err(SigningError::KeyAssociationUnknown);
    }
    let key = key_handles[0];

    // Sign: the token hashes internally with this mechanism — the payload
    // is the raw message, never a pre-computed digest.
    let mechanism = cryptoki::mechanism::Mechanism::Sha256RsaPkcs;
    let signature = session
        .sign(&mechanism, key, payload)
        .map_err(|_| SigningError::SigningFailed)?;

    // Prove the association cryptographically: verify the signature
    // against the public certificate's key through the platform verifier.
    let proven =
        crate::cms_sign::verify_rsa_sha256(&certificate_der, payload, &signature).unwrap_or(false);
    if !proven {
        return Err(SigningError::AssociationUnproven);
    }
    Ok(SigningReport {
        certificate_sha256: certificate_sha256.to_string(),
        mechanism: "ckm-sha256-rsa-pkcs",
        payload_sha256: sha256_hex(payload),
        signature_sha256: sha256_hex(&signature),
        signature_length: signature.len(),
        association_proven: true,
        revocation_checked: false,
        trust_note: "signature-integrity-only-not-trust-or-revocation",
    })
}
