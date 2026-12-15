//! User-scoped encrypted vault (15.02): a single versioned DPAPI-protected
//! file holding private identity fields. Plaintext outside the encryption
//! envelope is limited to format version and framing — never labels, keys,
//! counts or values. Corruption or account-recovery failure is a typed
//! error; the vault never falls back to plaintext and never overwrites an
//! unreadable original.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

const MAGIC: &[u8; 8] = b"SGNVLT01";
const VAULT_FILE: &str = "identity-vault.bin";
const VAULT_TEMP: &str = "identity-vault.tmp";
const MAX_VAULT_BYTES: u64 = 256 * 1024;
const MAX_FIELDS_PER_IDENTITY: usize = 64;
const MAX_KEY_CHARS: usize = 64;
const MAX_VALUE_BYTES: usize = 4096;
const MAX_IDENTITIES: usize = 256;
const MAX_TOKENS: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VaultError {
    /// The vault file is absent — an empty vault, not corruption.
    Absent,
    /// Content failed DPAPI unprotection, framing or schema validation.
    /// Never fall back to plaintext and never overwrite the original.
    Corrupt,
    /// DPAPI itself is unavailable or rejected the operation.
    ProtectionUnavailable,
    Io,
    Busy,
    IdentityUnknown,
    InvalidField,
    TooLarge,
    /// Referenced token record does not exist.
    TokenUnknown,
    /// Token record is still linked — deletion requires unlinking first.
    TokenLinked,
}

impl VaultError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::Absent => "vault-absent",
            Self::Corrupt => "vault-corrupt",
            Self::ProtectionUnavailable => "vault-protection-unavailable",
            Self::Io => "vault-io-failure",
            Self::Busy => "vault-busy",
            Self::IdentityUnknown => "identity-not-found",
            Self::InvalidField => "invalid-vault-field",
            Self::TooLarge => "vault-too-large",
            Self::TokenUnknown => "token-not-found",
            Self::TokenLinked => "token-still-linked",
        }
    }
}

#[derive(Clone, Default, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct IdentityRecord {
    /// Field key → secret value. Keys and values only ever exist inside
    /// the encryption envelope or process memory.
    fields: std::collections::BTreeMap<String, String>,
    /// Linked token record IDs — references only, never credentials. A
    /// link is a private local association, not evidence of authority.
    links: std::collections::BTreeSet<String>,
}

/// One token credential record: the single canonical store of an optional
/// saved PIN per token and authentication role. Multiple identities share
/// one record rather than duplicating secret copies.
#[derive(Clone, Default, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct TokenRecord {
    /// Verified token selector (strict SHA-256 hex) captured at enrollment.
    selector: String,
    /// Provider identity string as declared by the fixture at enrollment.
    provider: String,
    /// Permitted certificate SHA-256 fingerprints — explicit, never inferred.
    certificates: std::collections::BTreeSet<String>,
    /// Authentication role label, e.g. "user".
    role: String,
    /// Optional saved PIN — inside the encryption envelope only. Never an
    /// identity field, never a public catalog value, never agent-readable.
    pin: Option<String>,
}

#[derive(Clone, Default, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct VaultContent {
    schema_version: String,
    revision: u64,
    /// Identity opaque ID → record.
    identities: std::collections::BTreeMap<String, IdentityRecord>,
    /// Token opaque ID → record.
    tokens: std::collections::BTreeMap<String, TokenRecord>,
}

fn vault_path(directory: &Path) -> PathBuf {
    directory.join(VAULT_FILE)
}

/// Read and decrypt the vault. An absent file yields an empty vault so a
/// first write can proceed; corrupted content is a hard error.
pub fn load(directory: &Path) -> Result<Vault, VaultError> {
    let path = vault_path(directory);
    // The read side follows the same boundary discipline as the write
    // side: a planted junction must not redirect the blob source, and the
    // validated handle is read directly rather than reopening the path.
    use std::io::Read as _;
    let file = match crate::local_boundary::open_read_only(&path) {
        Ok(file) => file,
        Err(error) if error.reason == "path-not-found" => {
            return Ok(Vault {
                directory: directory.to_path_buf(),
                content: VaultContent {
                    schema_version: "1.0".into(),
                    revision: 0,
                    identities: Default::default(),
                    tokens: Default::default(),
                },
                absent: true,
            });
        }
        Err(_) => return Err(VaultError::Io),
    };
    let mut bytes = Vec::new();
    file.take(MAX_VAULT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| VaultError::Io)?;
    if bytes.len() > MAX_VAULT_BYTES as usize {
        return Err(VaultError::Corrupt);
    }
    let content = decode(&bytes)?;
    Ok(Vault {
        directory: directory.to_path_buf(),
        content,
        absent: false,
    })
}

fn decode(bytes: &[u8]) -> Result<VaultContent, VaultError> {
    let Some(framed) = bytes.strip_prefix(MAGIC.as_slice()) else {
        return Err(VaultError::Corrupt);
    };
    let mut plaintext = unprotect(framed)?;
    let parsed = serde_json::from_slice::<VaultContent>(&plaintext);
    for byte in plaintext.iter_mut() {
        *byte = 0;
    }
    let content = parsed.map_err(|_| VaultError::Corrupt)?;
    if content.schema_version != "1.0"
        || content.identities.len() > MAX_IDENTITIES
        || content.tokens.len() > MAX_TOKENS
        || content
            .identities
            .values()
            .any(|record| record.fields.len() > MAX_FIELDS_PER_IDENTITY)
        || content
            .tokens
            .values()
            .any(|record| record.certificates.is_empty() || record.certificates.len() > 8)
    {
        return Err(VaultError::Corrupt);
    }
    // Referential integrity: a link referencing a missing token record is
    // corruption — associations fail closed, never silently dropped.
    let dangling = content
        .identities
        .values()
        .flat_map(|record| record.links.iter())
        .any(|token| !content.tokens.contains_key(token));
    if dangling {
        return Err(VaultError::Corrupt);
    }
    Ok(content)
}

pub struct Vault {
    directory: PathBuf,
    content: VaultContent,
    absent: bool,
}

impl Vault {
    pub fn revision(&self) -> u64 {
        self.content.revision
    }

    /// Whether any field exists for the identity — existence only, never
    /// exposing keys or values through this crate's public reports.
    pub fn has_fields(&self, identity_id: &str) -> bool {
        self.content
            .identities
            .get(identity_id)
            .is_some_and(|record| !record.fields.is_empty())
    }

    /// Store or replace one field value. Values are exact strings — no
    /// normalization, so leading zeroes survive byte-for-byte.
    pub fn set_field(
        &mut self,
        identity_id: &str,
        key: &str,
        value: &str,
    ) -> Result<(), VaultError> {
        if !valid_key(key) || value.len() > MAX_VALUE_BYTES {
            return Err(VaultError::InvalidField);
        }
        if !self.content.identities.contains_key(identity_id)
            && self.content.identities.len() >= MAX_IDENTITIES
        {
            return Err(VaultError::TooLarge);
        }
        let record = self
            .content
            .identities
            .entry(identity_id.to_string())
            .or_default();
        if !record.fields.contains_key(key) && record.fields.len() >= MAX_FIELDS_PER_IDENTITY {
            return Err(VaultError::TooLarge);
        }
        record.fields.insert(key.to_string(), value.to_string());
        Ok(())
    }

    /// Copy of a field value for the private UI's explicit review action.
    /// Never exposed through result envelopes, argv, logs or MCP.
    pub fn field_value(&self, identity_id: &str, key: &str) -> Option<String> {
        self.content
            .identities
            .get(identity_id)?
            .fields
            .get(key)
            .cloned()
    }

    pub fn field_keys(&self, identity_id: &str) -> Vec<String> {
        self.content
            .identities
            .get(identity_id)
            .map(|record| record.fields.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// Persist atomically: serialize, protect, write a temporary file inside
    /// the same directory and replace the vault in one rename. The catalog's
    /// exclusive lock discipline applies before mutation; a crash can leave
    /// the temporary file but never a half-written vault.
    pub fn save(&mut self) -> Result<(), VaultError> {
        // Locking is structural, not caller discipline: the exclusive lock
        // is held for the whole mutate-replace sequence so a concurrent
        // same-user process can never interleave a write.
        let _lock = lock_file(&self.directory)?;
        self.content.revision = self.content.revision.saturating_add(1);
        let mut plaintext = serde_json::to_vec(&self.content).map_err(|_| VaultError::TooLarge)?;
        // The write cap must match the read cap with room for DPAPI
        // inflation: a vault that saves but can never load again is
        // effective data loss, so reject before replacing anything.
        if plaintext.len() > MAX_VAULT_BYTES as usize / 2 {
            for byte in plaintext.iter_mut() {
                *byte = 0;
            }
            return Err(VaultError::TooLarge);
        }
        let result = protect(&plaintext);
        for byte in plaintext.iter_mut() {
            *byte = 0;
        }
        let protected = result?;
        let mut framed = Vec::with_capacity(MAGIC.len() + protected.len());
        framed.extend_from_slice(MAGIC);
        framed.extend_from_slice(&protected);
        write_atomic(&self.directory, &framed)?;
        self.absent = false;
        Ok(())
    }

    /// Enroll a token record, returning its new opaque ID. The selector
    /// and fingerprints must already be verified shapes — enrollment-time
    /// uniqueness proof happens in the caller against a live fixture.
    pub fn add_token(
        &mut self,
        selector: &str,
        provider: &str,
        certificates: &[String],
        role: &str,
    ) -> Result<String, VaultError> {
        if !sha256_hex_shape(selector)
            || certificates.is_empty()
            || certificates.len() > 8
            || !certificates.iter().all(|cert| sha256_hex_shape(cert))
            || !bounded_label(provider)
            || !bounded_label(role)
        {
            return Err(VaultError::InvalidField);
        }
        if self.content.tokens.len() >= MAX_TOKENS {
            return Err(VaultError::TooLarge);
        }
        let id = self.fresh_token_id()?;
        let unique: std::collections::BTreeSet<String> = certificates.iter().cloned().collect();
        if unique.len() != certificates.len() {
            return Err(VaultError::InvalidField);
        }
        self.content.tokens.insert(
            id.clone(),
            TokenRecord {
                selector: selector.to_string(),
                provider: provider.to_string(),
                certificates: unique,
                role: role.to_string(),
                pin: None,
            },
        );
        Ok(id)
    }

    fn fresh_token_id(&self) -> Result<String, VaultError> {
        for _ in 0..8 {
            let id = crate::identity::random_id().map_err(|_| VaultError::Io)?;
            if !self.content.tokens.contains_key(&id) {
                return Ok(id);
            }
        }
        Err(VaultError::Io)
    }

    /// Delete a token record. Requires prior unlinking — a linked record
    /// is never cascade-deleted, so shared credentials survive.
    pub fn remove_token(&mut self, token_id: &str) -> Result<(), VaultError> {
        if !self.content.tokens.contains_key(token_id) {
            return Err(VaultError::TokenUnknown);
        }
        let linked = self
            .content
            .identities
            .values()
            .any(|record| record.links.contains(token_id));
        if linked {
            return Err(VaultError::TokenLinked);
        }
        self.content.tokens.remove(token_id);
        Ok(())
    }

    /// Link one identity to one token record. Explicit associations only —
    /// nothing is inferred from names, subjects or slots.
    pub fn link(&mut self, identity_id: &str, token_id: &str) -> Result<(), VaultError> {
        if !self.content.tokens.contains_key(token_id) {
            return Err(VaultError::TokenUnknown);
        }
        // Identity records are created on demand exactly as in set_field;
        // the private UI validates the ID against the catalog listing.
        if !self.content.identities.contains_key(identity_id)
            && self.content.identities.len() >= MAX_IDENTITIES
        {
            return Err(VaultError::TooLarge);
        }
        self.content
            .identities
            .entry(identity_id.to_string())
            .or_default()
            .links
            .insert(token_id.to_string());
        Ok(())
    }

    /// Unlink removes only that one relationship — never the token record,
    /// the PIN, other identities or other links.
    pub fn unlink(&mut self, identity_id: &str, token_id: &str) -> Result<(), VaultError> {
        if !self.content.tokens.contains_key(token_id) {
            return Err(VaultError::TokenUnknown);
        }
        if let Some(record) = self.content.identities.get_mut(identity_id) {
            record.links.remove(token_id);
        }
        Ok(())
    }

    pub fn linked_tokens(&self, identity_id: &str) -> Vec<String> {
        self.content
            .identities
            .get(identity_id)
            .map(|record| record.links.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Identities linked to one token — used to warn about affected
    /// identities before explicit PIN removal.
    pub fn token_users(&self, token_id: &str) -> Vec<String> {
        self.content
            .identities
            .iter()
            .filter(|(_, record)| record.links.contains(token_id))
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// The enrolled selector for one token, if the record exists. Exposed
    /// for resolution-time matching against observable tokens — a strict
    /// SHA-256 hex string, never a credential.
    pub fn token_selector(&self, token_id: &str) -> Option<String> {
        self.content
            .tokens
            .get(token_id)
            .map(|record| record.selector.clone())
    }

    pub fn token_exists(&self, token_id: &str) -> bool {
        self.content.tokens.contains_key(token_id)
    }

    /// Store or replace the optional PIN for one token record. Replacing
    /// affects only this single record; a failed login never clears it.
    pub fn set_pin(&mut self, token_id: &str, pin: &str) -> Result<(), VaultError> {
        if pin.is_empty() || pin.len() > 64 || pin.bytes().any(|byte| byte < 0x20) {
            return Err(VaultError::InvalidField);
        }
        let Some(record) = self.content.tokens.get_mut(token_id) else {
            return Err(VaultError::TokenUnknown);
        };
        record.pin = Some(pin.to_string());
        Ok(())
    }

    /// Explicit PIN removal — never a consequence of failed authentication.
    pub fn clear_pin(&mut self, token_id: &str) -> Result<(), VaultError> {
        let Some(record) = self.content.tokens.get_mut(token_id) else {
            return Err(VaultError::TokenUnknown);
        };
        record.pin = None;
        Ok(())
    }

    pub fn has_pin(&self, token_id: &str) -> bool {
        self.content
            .tokens
            .get(token_id)
            .is_some_and(|record| record.pin.is_some())
    }

    /// Copy of the stored PIN for the private authentication flow only.
    /// Never exposed through result envelopes, argv, logs or MCP.
    pub fn pin_value(&self, token_id: &str) -> Option<String> {
        self.content.tokens.get(token_id)?.pin.clone()
    }

    /// Certificate fingerprints permitted for one token record — explicit
    /// enrollment-time bindings, never inferred authority.
    pub fn token_certificates(&self, token_id: &str) -> Vec<String> {
        self.content
            .tokens
            .get(token_id)
            .map(|record| record.certificates.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// All token record IDs — opaque handles for the private UI's
    /// selection menus. Never agent-facing.
    pub fn token_ids(&self) -> Vec<String> {
        self.content.tokens.keys().cloned().collect()
    }

    /// Non-secret enrollment metadata for the private console only.
    pub fn token_summary(&self, token_id: &str) -> Option<(String, String)> {
        let record = self.content.tokens.get(token_id)?;
        Some((record.selector.clone(), record.provider.clone()))
    }

    /// Find an enrolled token by its verified selector — re-enrolling the
    /// same token reuses the single canonical credential record.
    pub fn token_id_for_selector(&self, selector: &str) -> Option<String> {
        self.content
            .tokens
            .iter()
            .find(|(_, record)| record.selector == selector)
            .map(|(id, _)| id.clone())
    }

    /// Permit one additional certificate fingerprint on an existing token
    /// record — explicit enrollment, never inferred.
    pub fn permit_certificate(
        &mut self,
        token_id: &str,
        fingerprint: &str,
    ) -> Result<(), VaultError> {
        if !sha256_hex_shape(fingerprint) {
            return Err(VaultError::InvalidField);
        }
        let Some(record) = self.content.tokens.get_mut(token_id) else {
            return Err(VaultError::TokenUnknown);
        };
        if !record.certificates.contains(fingerprint) && record.certificates.len() >= 8 {
            return Err(VaultError::TooLarge);
        }
        record.certificates.insert(fingerprint.to_string());
        Ok(())
    }

    /// Remove an identity record and its links only — shared token
    /// records and their credentials are preserved untouched.
    pub fn remove_identity(&mut self, identity_id: &str) {
        self.content.identities.remove(identity_id);
    }

    pub fn is_absent(&self) -> bool {
        self.absent
    }
}

fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= MAX_KEY_CHARS
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

/// Atomic replacement: write the temporary file with exclusive access, then
/// rename over the target. Windows rename cannot replace without delete
/// semantics, so use ReplaceFile-style MoveFileExW behavior through the
/// same verified primitive the catalog writer uses — here replacement is
/// intended, unlike publish's no-overwrite contract.
fn sha256_hex_shape(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn bounded_label(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 64
        && text
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, ' ' | '-' | '_' | '.'))
}

fn write_atomic(directory: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
    };
    let temporary = directory.join(VAULT_TEMP);
    std::fs::create_dir_all(directory).map_err(|_| VaultError::Io)?;
    // An existing vault that fails boundary validation (reparse point,
    // device, non-local) must never be replaced through the link.
    match crate::local_boundary::open_read_only(&vault_path(directory)) {
        Ok(_) => {}
        Err(error) if error.reason == "path-not-found" => {}
        Err(_) => return Err(VaultError::Io),
    }
    {
        // Exclusive, reparse-pinned temporary — the catalog writer's exact
        // discipline: a pre-planted junction must not redirect the write.
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&temporary)
            .map_err(|_| VaultError::Io)?;
        let attributes = file
            .metadata()
            .map_err(|_| VaultError::Io)?
            .file_attributes();
        if attributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0 {
            return Err(VaultError::Io);
        }
        file.write_all(bytes).map_err(|_| VaultError::Io)?;
        file.sync_all().map_err(|_| VaultError::Io)?;
    }
    replace_file(&temporary, &vault_path(directory)).map_err(|_| VaultError::Io)
}

#[cfg(target_os = "windows")]
fn replace_file(temporary: &Path, target: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };
    let wide = |path: &Path| {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect::<Vec<u16>>()
    };
    let from = wide(temporary);
    let to = wide(target);
    let result = unsafe {
        MoveFileExW(
            from.as_ptr(),
            to.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if result == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(target_os = "windows"))]
fn replace_file(temporary: &Path, target: &Path) -> std::io::Result<()> {
    std::fs::rename(temporary, target)
}

#[cfg(target_os = "windows")]
fn protect(plaintext: &[u8]) -> Result<Vec<u8>, VaultError> {
    dpapi(true, plaintext)
}

#[cfg(target_os = "windows")]
fn unprotect(ciphertext: &[u8]) -> Result<Vec<u8>, VaultError> {
    dpapi(false, ciphertext)
}

/// User-scope DPAPI with UI forbidden: no prompts, no optional entropy (the
/// spec forbids embedding entropy secrets in source). Protection failure
/// during unprotect means corruption or account-recovery loss — never a
/// plaintext fallback.
#[cfg(target_os = "windows")]
fn dpapi(protecting: bool, input: &[u8]) -> Result<Vec<u8>, VaultError> {
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    };
    if input.len() > u32::MAX as usize {
        return Err(VaultError::TooLarge);
    }
    let input_blob = CRYPT_INTEGER_BLOB {
        cbData: input.len() as u32,
        pbData: input.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    // The protect/unprotect signatures differ in the description parameter,
    // so each call sites its own FFI symbol.
    let result = unsafe {
        if protecting {
            CryptProtectData(
                &input_blob,
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &input_blob,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        }
    };
    if result == 0 {
        return Err(if protecting {
            VaultError::ProtectionUnavailable
        } else {
            VaultError::Corrupt
        });
    }
    if output.pbData.is_null() || output.cbData == 0 {
        return Err(VaultError::ProtectionUnavailable);
    }
    let bytes =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) }.to_vec();
    unsafe {
        std::ptr::write_bytes(output.pbData, 0, output.cbData as usize);
        windows_sys::Win32::Foundation::LocalFree(output.pbData as *mut core::ffi::c_void);
    }
    Ok(bytes)
}

#[cfg(not(target_os = "windows"))]
fn protect(_plaintext: &[u8]) -> Result<Vec<u8>, VaultError> {
    Err(VaultError::ProtectionUnavailable)
}

#[cfg(not(target_os = "windows"))]
fn unprotect(_ciphertext: &[u8]) -> Result<Vec<u8>, VaultError> {
    Err(VaultError::Corrupt)
}

// Exclusive write lock with the catalog's discipline: no sharing, no
// reparse points; a sharing violation maps to Busy.
#[cfg(target_os = "windows")]
pub(crate) fn lock_file(directory: &Path) -> Result<File, VaultError> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
    let path = directory.join("identity-vault.lock");
    std::fs::create_dir_all(directory).map_err(|_| VaultError::Io)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&path)
        .map_err(|error| {
            if error.raw_os_error() == Some(32) {
                VaultError::Busy
            } else {
                VaultError::Io
            }
        })?;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    };
    let attributes = file
        .metadata()
        .map_err(|_| VaultError::Io)?
        .file_attributes();
    if attributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(VaultError::Io);
    }
    Ok(file)
}
