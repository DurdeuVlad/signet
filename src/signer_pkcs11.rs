//! Real PKCS#11-backed signer port (08.05): the production
//! implementation of the signing port contract over cryptoki. The port
//! owns a logged-in session and the private-key object handle selected
//! strictly by certificate CKA_ID association; the engine's exact
//! input-form discipline is honored by passing the prepared bytes to the
//! token untouched — raw RSA for DigestInfo-wrapped input, never a
//! re-hash. No export operation exists anywhere in this surface.

#![cfg(windows)]

use std::path::Path;

use cryptoki::mechanism::MechanismType;
use cryptoki::object::{Attribute, AttributeType, ObjectClass};
use cryptoki::session::UserType;

use crate::signer::{Mechanism, SignOutcome, SignerPort};

/// What can fail constructing the port — before any signing is asked
/// for. Distinct from signing outcomes: construction failures mean no
/// session exists at all.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PortError {
    ModuleLoadFailed,
    TokenNotFound,
    TokenChanged,
    CertificateNotFound,
    CertificateAmbiguous,
    KeyAssociationUnknown,
    LoginFailed,
}

impl PortError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::ModuleLoadFailed => "module-load-failed",
            Self::TokenNotFound => "token-not-found",
            Self::TokenChanged => "token-changed",
            Self::CertificateNotFound => "certificate-not-found",
            Self::CertificateAmbiguous => "certificate-ambiguous",
            Self::KeyAssociationUnknown => "key-association-unknown",
            Self::LoginFailed => "login-failed",
        }
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// A live signer port over one token session. Exactly one login attempt
/// happens at construction; the session is never shared concurrently —
/// the engine's global serialization lock already enforces that
/// discipline process-wide.
pub struct Pkcs11SignerPort {
    context: cryptoki::context::Pkcs11,
    session: cryptoki::session::Session,
    slot: cryptoki::slot::Slot,
    key: cryptoki::object::ObjectHandle,
    /// The enrolled binding: SHA-256 of the certificate DER — the
    /// identity the association check expects.
    key_id: String,
    key_type: String,
}

impl Pkcs11SignerPort {
    /// Construct the port: resolve the certificate by DER fingerprint,
    /// locate exactly one private key by CKA_ID association, and perform
    /// exactly one login attempt. `pin == None` means the middleware
    /// native dialog collects it — the PIN never enters this process.
    pub fn connect(
        module_path: &Path,
        certificate_sha256: &str,
        pin: Option<&str>,
    ) -> Result<Self, PortError> {
        let context = cryptoki::context::Pkcs11::new(module_path)
            .map_err(|_| PortError::ModuleLoadFailed)?;
        context
            .initialize(cryptoki::context::CInitializeArgs::new(
                cryptoki::context::CInitializeFlags::OS_LOCKING_OK,
            ))
            .map_err(|_| PortError::ModuleLoadFailed)?;
        let slots = context
            .get_slots_with_token()
            .map_err(|_| PortError::ModuleLoadFailed)?;
        if slots.is_empty() {
            return Err(PortError::TokenNotFound);
        }
        let mut found: Option<(cryptoki::slot::Slot, Vec<u8>)> = None;
        for slot in &slots {
            let session = context
                .open_ro_session(*slot)
                .map_err(|_| PortError::TokenChanged)?;
            let handles = session
                .find_objects(&[Attribute::Class(ObjectClass::CERTIFICATE)])
                .map_err(|_| PortError::TokenChanged)?;
            for handle in handles {
                let attributes = session
                    .get_attributes(handle, &[AttributeType::Value, AttributeType::Id])
                    .map_err(|_| PortError::TokenChanged)?;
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
                        return Err(PortError::CertificateAmbiguous);
                    }
                    found = Some((*slot, cka_id));
                }
            }
        }
        let Some((slot, cka_id)) = found else {
            return Err(PortError::CertificateNotFound);
        };
        if cka_id.is_empty() {
            return Err(PortError::KeyAssociationUnknown);
        }

        let session = context
            .open_rw_session(slot)
            .map_err(|_| PortError::TokenChanged)?;
        let auth_pin =
            pin.map(|value| cryptoki::types::AuthPin::new(value.to_string().into_boxed_str()));
        session
            .login(UserType::User, auth_pin.as_ref())
            .map_err(|_| PortError::LoginFailed)?;

        let key_handles = session
            .find_objects(&[
                Attribute::Class(ObjectClass::PRIVATE_KEY),
                Attribute::Id(cka_id),
            ])
            .map_err(|_| PortError::TokenChanged)?;
        if key_handles.len() != 1 {
            return Err(PortError::KeyAssociationUnknown);
        }
        let key = key_handles[0];
        Ok(Self {
            context,
            session,
            slot,
            key,
            key_id: certificate_sha256.to_string(),
            key_type: "rsa".to_string(),
        })
    }

    /// The key type this port's key was enrolled as — rsa for the
    /// qualified-certificate tokens this crate evidences.
    pub fn key_type(&self) -> &str {
        &self.key_type
    }
}

impl SignerPort for Pkcs11SignerPort {
    fn capabilities(&mut self) -> Vec<Mechanism> {
        let Ok(list) = self.context.get_mechanism_list(self.slot) else {
            return Vec::new();
        };
        let mut mechanisms = Vec::new();
        // Raw RSA is the token-side operation for DigestInfo-wrapped
        // input: the engine has already hashed and wrapped exactly once.
        if list.contains(&MechanismType::RSA_PKCS) {
            mechanisms.push(Mechanism::RsaPkcs1Sha256);
        }
        if list.contains(&MechanismType::ECDSA) {
            mechanisms.push(Mechanism::EcdsaSha256);
        }
        mechanisms
    }

    fn sign_once(&mut self, mechanism: Mechanism, input: &[u8]) -> SignOutcome {
        let cryptoki_mechanism = match mechanism {
            Mechanism::RsaPkcs1Sha256 => cryptoki::mechanism::Mechanism::RsaPkcs,
            Mechanism::EcdsaSha256 => cryptoki::mechanism::Mechanism::Ecdsa,
        };
        match self.session.sign(&cryptoki_mechanism, self.key, input) {
            Ok(signature) => SignOutcome::Success(signature),
            Err(error) => {
                // Device removal and invalid handles are token-changed —
                // terminal and never retried. Everything else is unknown
                // completion: the operation may or may not have happened.
                let rendered = format!("{error:?}");
                if rendered.contains("DEVICE_REMOVED") || rendered.contains("SESSION_HANDLE") {
                    SignOutcome::TokenRemoved
                } else {
                    SignOutcome::Unknown
                }
            }
        }
    }

    fn signed_key_id(&self) -> Option<String> {
        Some(self.key_id.clone())
    }
}
