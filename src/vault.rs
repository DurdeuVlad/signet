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
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct VaultContent {
    schema_version: String,
    revision: u64,
    /// Identity opaque ID → field key → secret value. Keys and values only
    /// ever exist inside the encryption envelope or process memory.
    identities: std::collections::BTreeMap<String, std::collections::BTreeMap<String, String>>,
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
        || content.identities.len() > 256
        || content
            .identities
            .values()
            .any(|fields| fields.len() > MAX_FIELDS_PER_IDENTITY)
    {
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
            .is_some_and(|fields| !fields.is_empty())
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
        let fields = self
            .content
            .identities
            .entry(identity_id.to_string())
            .or_default();
        if !fields.contains_key(key) && fields.len() >= MAX_FIELDS_PER_IDENTITY {
            return Err(VaultError::TooLarge);
        }
        fields.insert(key.to_string(), value.to_string());
        Ok(())
    }

    /// Copy of a field value for the private UI's explicit review action.
    /// Never exposed through result envelopes, argv, logs or MCP.
    pub fn field_value(&self, identity_id: &str, key: &str) -> Option<String> {
        self.content.identities.get(identity_id)?.get(key).cloned()
    }

    pub fn field_keys(&self, identity_id: &str) -> Vec<String> {
        self.content
            .identities
            .get(identity_id)
            .map(|fields| fields.keys().cloned().collect())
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
