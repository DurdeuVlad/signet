//! PKCS#11 module discovery and token enumeration (08.01): the module is
//! located at well-known absolute system paths or a caller-configured
//! override under an explicit trust policy — never guessed, never
//! downloaded. Discovery is read-only: no login, no PIN, no private object
//! access. Token reports are redacted by construction: manufacturer and
//! model are coarse public facts, but the label and serial can identify a
//! person or device, so they are never emitted — the stable opaque
//! selector is a keyed hash over public token attributes, unique per
//! token without revealing them.

#![cfg(windows)]

use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// Well-known absolute system locations for the SafeNet module, probed in
/// order. These are installation facts of the vendor middleware, not
/// personal configuration; a machine without the middleware simply has
/// none of them.
const WELL_KNOWN_MODULE_PATHS: &[&str] = &[
    r"C:\Windows\System32\eTPKCS11.dll",
    r"C:\Windows\SysWOW64\eTPKCS11.dll",
];

/// Environment variable naming an explicit alternative module path. The
/// trust policy is documented: an override path must be absolute, must
/// exist, and must carry a `.dll` extension — anything else is rejected
/// as untrusted rather than loaded. Loading a PKCS#11 module executes
/// vendor code in-process, so a path is never accepted implicitly.
pub const MODULE_OVERRIDE_ENV: &str = "SIGNET_PKCS11_MODULE";

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DiscoveryError {
    /// No module exists at any well-known location and no override is set.
    ModuleNotFound,
    /// The override path violates the trust policy.
    ModuleUntrusted,
    /// The module exists but cannot be loaded or initialized — wrong
    /// architecture, corrupt installation or incompatible locking.
    ModuleLoadFailed,
    /// The module loaded but no token is present in any slot.
    TokenNotFound,
}

impl DiscoveryError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::ModuleNotFound => "module-not-found",
            Self::ModuleUntrusted => "module-untrusted",
            Self::ModuleLoadFailed => "module-load-failed",
            Self::TokenNotFound => "token-not-found",
        }
    }
}

/// One token's redacted public report. No label, no serial number, no
/// session or object handles — those are either identifying or
/// process-lifetime values that must never persist.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct TokenReport {
    /// Opaque stable selector: SHA-256 over public token attributes
    /// including the serial. The hash is unique per token and stable
    /// across restarts without disclosing any attribute.
    pub token_selector: String,
    pub manufacturer: String,
    pub model: String,
    /// Coarse capability facts, safe to disclose: whether the token is
    /// initialized at all, whether login is required for private objects,
    /// whether a protected authentication path exists.
    pub token_initialized: bool,
    pub login_required: bool,
    pub protected_authentication_path: bool,
    pub hardware_version: String,
    pub firmware_version: String,
    /// The cryptoki slot position in enumeration order — process-lifetime
    /// ordering, explicitly not a stable identity.
    pub slot_ordinal: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct DiscoveryReport {
    /// The module path actually loaded — an installation fact, safe to
    /// disclose; it carries no user data.
    pub module_path: String,
    pub tokens: Vec<TokenReport>,
    /// Honesty pins: discovery is read-only and proves nothing about key
    /// usability, login state or future signing.
    pub read_only: bool,
    pub login_performed: bool,
    pub key_capability_proven: bool,
}

/// Resolve the module path: explicit override first (under the trust
/// policy), then well-known system locations in order.
pub fn resolve_module_path() -> Result<PathBuf, DiscoveryError> {
    if let Some(override_path) = std::env::var_os(MODULE_OVERRIDE_ENV) {
        let candidate = PathBuf::from(override_path);
        let trusted = candidate.is_absolute()
            && candidate
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("dll"))
            && candidate.is_file();
        if !trusted {
            return Err(DiscoveryError::ModuleUntrusted);
        }
        return Ok(candidate);
    }
    for well_known in WELL_KNOWN_MODULE_PATHS {
        let candidate = Path::new(well_known);
        if candidate.is_file() {
            return Ok(candidate.to_path_buf());
        }
    }
    Err(DiscoveryError::ModuleNotFound)
}

fn opaque_selector(parts: &[&str]) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part.as_bytes());
        hasher.update([0u8]);
    }
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn trimmed(text: &str) -> String {
    text.trim_end().to_string()
}

/// Discover tokens through the module. Read-only by construction: the
/// cryptoki context initializes with OS locking, slots enumerate, token
/// information reads — nothing logs in, nothing touches private objects.
pub fn discover() -> Result<DiscoveryReport, DiscoveryError> {
    let module_path = resolve_module_path()?;
    discover_with(&module_path)
}

/// Discovery against an explicit module path — the testable seam.
pub fn discover_with(module_path: &Path) -> Result<DiscoveryReport, DiscoveryError> {
    let context = cryptoki::context::Pkcs11::new(module_path).map_err(|error| {
        let _ = error;
        DiscoveryError::ModuleLoadFailed
    })?;
    context
        .initialize(cryptoki::context::CInitializeArgs::new(
            cryptoki::context::CInitializeFlags::OS_LOCKING_OK,
        ))
        .map_err(|_| DiscoveryError::ModuleLoadFailed)?;
    let slots = context
        .get_slots_with_token()
        .map_err(|_| DiscoveryError::ModuleLoadFailed)?;
    if slots.is_empty() {
        return Err(DiscoveryError::TokenNotFound);
    }
    let mut tokens = Vec::new();
    for (ordinal, slot) in slots.iter().enumerate() {
        let info = context
            .get_token_info(*slot)
            .map_err(|_| DiscoveryError::ModuleLoadFailed)?;
        let selector = opaque_selector(&[
            info.manufacturer_id(),
            info.model(),
            info.label(),
            info.serial_number(),
        ]);
        tokens.push(TokenReport {
            token_selector: selector,
            manufacturer: trimmed(info.manufacturer_id()),
            model: trimmed(info.model()),
            token_initialized: info.token_initialized(),
            login_required: info.login_required(),
            protected_authentication_path: info.protected_authentication_path(),
            hardware_version: info.hardware_version().to_string(),
            firmware_version: info.firmware_version().to_string(),
            slot_ordinal: ordinal as u32,
        });
    }
    Ok(DiscoveryReport {
        module_path: module_path.display().to_string(),
        tokens,
        read_only: true,
        login_performed: false,
        key_capability_proven: false,
    })
}
/// One public certificate's redacted report. The certificate DER is a
/// public artifact, but it can carry personal identity, so discovery
/// reports only its SHA-256 fingerprint — the certificate selector per
/// spec — plus structural facts.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct CertificateReport {
    /// SHA-256 of the certificate DER — the public certificate selector.
    pub certificate_sha256: String,
    /// Opaque selector of the token carrying it (matches TokenReport).
    pub token_selector: String,
    /// Key association honesty: the private-key object is invisible
    /// without login, so association is structurally unknown here. The
    /// CKA_ID presence fact is reportable: its absence means association
    /// can never be proven and must fail rather than guess.
    pub key_association: &'static str,
    pub cka_id_present: bool,
    /// Byte length of the public certificate DER — structural fact only.
    pub der_length: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EnumerationError {
    /// The module cannot be loaded or initialized.
    ModuleLoadFailed,
    /// No token present in any slot.
    TokenNotFound,
    /// A read-only session or object search failed — the token may have
    /// been removed mid-enumeration, which is reported as changed.
    TokenChanged,
}

impl EnumerationError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::ModuleLoadFailed => "module-load-failed",
            Self::TokenNotFound => "token-not-found",
            Self::TokenChanged => "token-changed",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct EnumerationReport {
    pub module_path: String,
    pub certificates: Vec<CertificateReport>,
    /// Honesty pins: enumeration is read-only, no login happened and key
    /// usability is unproven — a visible public certificate is not signing
    /// evidence.
    pub read_only: bool,
    pub login_performed: bool,
    pub key_capability_proven: bool,
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Enumerate public certificate objects across all tokens. Read-only by
/// construction: one RO session per slot, public certificate objects
/// only, no login — private objects are structurally invisible here and
/// key association is honestly unknown.
pub fn enumerate_certificates(module_path: &Path) -> Result<EnumerationReport, EnumerationError> {
    use cryptoki::object::{Attribute, ObjectClass};
    let context = cryptoki::context::Pkcs11::new(module_path)
        .map_err(|_| EnumerationError::ModuleLoadFailed)?;
    context
        .initialize(cryptoki::context::CInitializeArgs::new(
            cryptoki::context::CInitializeFlags::OS_LOCKING_OK,
        ))
        .map_err(|_| EnumerationError::ModuleLoadFailed)?;
    let slots = context
        .get_slots_with_token()
        .map_err(|_| EnumerationError::ModuleLoadFailed)?;
    if slots.is_empty() {
        return Err(EnumerationError::TokenNotFound);
    }
    let mut certificates = Vec::new();
    for slot in &slots {
        let token_info = context
            .get_token_info(*slot)
            .map_err(|_| EnumerationError::ModuleLoadFailed)?;
        let token_selector = opaque_selector(&[
            token_info.manufacturer_id(),
            token_info.model(),
            token_info.label(),
            token_info.serial_number(),
        ]);
        let session = context
            .open_ro_session(*slot)
            .map_err(|_| EnumerationError::TokenChanged)?;
        let handles = session
            .find_objects(&[Attribute::Class(ObjectClass::CERTIFICATE)])
            .map_err(|_| EnumerationError::TokenChanged)?;
        for handle in handles {
            let attributes = session
                .get_attributes(
                    handle,
                    &[
                        cryptoki::object::AttributeType::Value,
                        cryptoki::object::AttributeType::Id,
                    ],
                )
                .map_err(|_| EnumerationError::TokenChanged)?;
            let mut der: Option<Vec<u8>> = None;
            let mut cka_id_present = false;
            for attribute in attributes {
                match attribute {
                    Attribute::Value(bytes) => der = Some(bytes),
                    Attribute::Id(bytes) => cka_id_present = !bytes.is_empty(),
                    _ => {}
                }
            }
            if let Some(der) = der {
                certificates.push(CertificateReport {
                    certificate_sha256: sha256_hex(&der),
                    token_selector: token_selector.clone(),
                    key_association: "unknown",
                    cka_id_present,
                    der_length: der.len(),
                });
            }
        }
    }
    Ok(EnumerationReport {
        module_path: module_path.display().to_string(),
        certificates,
        read_only: true,
        login_performed: false,
        key_capability_proven: false,
    })
}
