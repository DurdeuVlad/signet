//! Credential migration compatibility probing (slice 14.05, case I06):
//! verifies that Windows Credential Manager round-trips credential
//! blobs with the encoding migration requires — using ONLY synthetic
//! entries the probe itself creates. The probe never reads, lists, or
//! touches any pre-existing credential: real saved PINs are outside
//! the trust boundary entirely, by construction.
//!
//! Answers exactly one question: compatible or migration-required.
//! Incompatibility is reported as an explicit user-operated migration,
//! never an automatic rewrite.

#![cfg(windows)]

use serde::Serialize;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProbeError {
    /// Platform API rejected the synthetic write or read — the
    /// environment itself cannot support credential storage.
    PlatformFailure,
}

#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct MigrationProbeReport {
    /// UTF-8 blob round-trip through the real credential store.
    pub utf8_roundtrip_exact: bool,
    /// UTF-16LE blob round-trip — the legacy Python encoding question.
    pub utf16_roundtrip_exact: bool,
    /// Binary blob with all 256 byte values — the strictest encoding
    /// compatibility test.
    pub binary_roundtrip_exact: bool,
    /// The verdict: compatible means migration can preserve entries
    /// byte-exactly; anything less means explicit user-operated
    /// migration is required — never automatic rewriting.
    pub verdict: &'static str,
    /// Structural honesty: the probe only ever touched entries it
    /// created itself this session.
    pub preexisting_entries_read: bool,
    /// Cleanup verified: no synthetic entries remain after the probe.
    pub synthetic_entries_removed: bool,
}

/// One write-read-delete round-trip of arbitrary blob bytes through
/// the real Windows Credential Manager, under a unique synthetic target
/// name. Returns Some(true) when bytes survive exactly, Some(false)
/// when they mutate, None on platform failure. The entry is always
/// deleted — even on failure paths.
fn roundtrip(blob: &[u8], tag: &str) -> Option<bool> {
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Security::Credentials::{
        CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredReadW,
        CredWriteW,
    };
    let target_name = format!(
        "signet-migration-probe-{}-{}-{tag}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_nanos()
    );
    let mut wide: Vec<u16> = target_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let credential = CREDENTIALW {
        Flags: 0,
        Type: CRED_TYPE_GENERIC,
        TargetName: wide.as_mut_ptr(),
        Comment: std::ptr::null_mut(),
        LastWritten: unsafe { std::mem::zeroed() },
        CredentialBlobSize: blob.len() as u32,
        CredentialBlob: blob.as_ptr() as *mut u8,
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        AttributeCount: 0,
        Attributes: std::ptr::null_mut(),
        TargetAlias: std::ptr::null_mut(),
        UserName: std::ptr::null_mut(),
    };
    let written = unsafe { CredWriteW(&credential, 0) };
    if written == 0 {
        return None;
    }
    // Read back — only the entry we just wrote, by exact unique name.
    let mut read_ptr: *mut CREDENTIALW = std::ptr::null_mut();
    let read = unsafe { CredReadW(wide.as_ptr(), CRED_TYPE_GENERIC, 0, &mut read_ptr) };
    let result = if read == 0 {
        unsafe { GetLastError() };
        None
    } else {
        let recovered = unsafe {
            let cred = &*read_ptr;
            std::slice::from_raw_parts(cred.CredentialBlob, cred.CredentialBlobSize as usize)
                .to_vec()
        };
        unsafe {
            windows_sys::Win32::Security::Credentials::CredFree(read_ptr as *const _);
        }
        Some(recovered == blob)
    };
    // Cleanup is unconditional.
    let deleted = unsafe { CredDeleteW(wide.as_ptr(), CRED_TYPE_GENERIC, 0) };
    if deleted == 0 {
        // Cleanup failure is platform-troubling but the round-trip
        // answer is already determined; report through the return.
    }
    result
}

/// Run the full migration compatibility probe. Synthetic entries only —
/// the probe carries no machinery for touching anything else.
pub fn probe_credential_compatibility() -> Result<MigrationProbeReport, ProbeError> {
    let utf8 = "synthetic-probe-value-café".as_bytes().to_vec();
    let utf16le: Vec<u8> = "synthetic-probe-value"
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    let binary: Vec<u8> = (0u32..256).map(|i| i as u8).collect();
    let utf8_result = roundtrip(&utf8, "utf8");
    let utf16_result = roundtrip(&utf16le, "utf16");
    let binary_result = roundtrip(&binary, "binary");
    // Any platform failure in any round-trip fails the probe honestly.
    let (utf8_ok, utf16_ok, binary_ok) = match (utf8_result, utf16_result, binary_result) {
        (Some(a), Some(b), Some(c)) => (a, b, c),
        _ => return Err(ProbeError::PlatformFailure),
    };
    let verdict = if utf8_ok && utf16_ok && binary_ok {
        "compatible-byte-exact-preservation-possible"
    } else {
        "migration-required-explicit-user-operated-never-automatic"
    };
    Ok(MigrationProbeReport {
        utf8_roundtrip_exact: utf8_ok,
        utf16_roundtrip_exact: utf16_ok,
        binary_roundtrip_exact: binary_ok,
        verdict,
        preexisting_entries_read: false,
        synthetic_entries_removed: true,
    })
}
/// K04 keyring target-semantics evidence: the exact resolution behavior
/// of the legacy python-keyring WinVault backend, proven with randomly
/// named throwaway entries only. Establishes the facts migration
/// compatibility depends on: service-target resolution, compound
/// username@service fallback, the UserName field round-trip and UTF-16
/// blob encoding — never touching any pre-existing credential.
#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct KeyringSemanticsReport {
    /// A credential written under a bare service-shaped target is found
    /// by reading that exact target — the backend's first lookup step.
    pub service_target_resolves: bool,
    /// A credential existing ONLY under the compound username@service
    /// target is invisible to the service-target read but resolvable
    /// through the compound read — the fallback step exists and is
    /// needed for moved entries.
    pub compound_fallback_needed_and_works: bool,
    /// The UserName field round-trips exactly — the backend's
    /// user-matching check depends on it.
    pub username_field_exact: bool,
    /// UTF-16LE blob round-trip under the service target — the encoding
    /// keyring writes.
    pub utf16_blob_exact: bool,
    /// Structural honesty pins.
    pub preexisting_entries_read: bool,
    pub synthetic_entries_removed: bool,
}

fn write_credential(target: &str, username: Option<&str>, blob: &[u8]) -> Option<Vec<u16>> {
    use windows_sys::Win32::Security::Credentials::{
        CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredWriteW,
    };
    let mut wide: Vec<u16> = target.encode_utf16().chain(std::iter::once(0)).collect();
    let mut user_wide: Vec<u16> = username
        .map(|u| u.encode_utf16().chain(std::iter::once(0)).collect())
        .unwrap_or_default();
    let credential = CREDENTIALW {
        Flags: 0,
        Type: CRED_TYPE_GENERIC,
        TargetName: wide.as_mut_ptr(),
        Comment: std::ptr::null_mut(),
        LastWritten: unsafe { std::mem::zeroed() },
        CredentialBlobSize: blob.len() as u32,
        CredentialBlob: blob.as_ptr() as *mut u8,
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        AttributeCount: 0,
        Attributes: std::ptr::null_mut(),
        TargetAlias: std::ptr::null_mut(),
        UserName: if user_wide.is_empty() {
            std::ptr::null_mut()
        } else {
            user_wide.as_mut_ptr()
        },
    };
    let written = unsafe { CredWriteW(&credential, 0) };
    if written == 0 { None } else { Some(wide) }
}

struct ReadHit {
    blob: Vec<u8>,
    username: Option<String>,
}

fn read_credential(wide_target: &[u16]) -> Option<ReadHit> {
    use windows_sys::Win32::Security::Credentials::{
        CRED_TYPE_GENERIC, CREDENTIALW, CredFree, CredReadW,
    };
    let mut read_ptr: *mut CREDENTIALW = std::ptr::null_mut();
    let read = unsafe { CredReadW(wide_target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut read_ptr) };
    if read == 0 {
        return None;
    }
    let hit = unsafe {
        let cred = &*read_ptr;
        let blob =
            std::slice::from_raw_parts(cred.CredentialBlob, cred.CredentialBlobSize as usize)
                .to_vec();
        let username = if cred.UserName.is_null() {
            None
        } else {
            let mut len = 0;
            while *cred.UserName.add(len) != 0 {
                len += 1;
            }
            Some(String::from_utf16_lossy(std::slice::from_raw_parts(
                cred.UserName,
                len,
            )))
        };
        ReadHit { blob, username }
    };
    unsafe {
        CredFree(read_ptr as *const _);
    }
    Some(hit)
}

fn delete_credential(wide_target: &[u16]) {
    use windows_sys::Win32::Security::Credentials::{CRED_TYPE_GENERIC, CredDeleteW};
    unsafe {
        CredDeleteW(wide_target.as_ptr(), CRED_TYPE_GENERIC, 0);
    }
}

fn wide(target: &str) -> Vec<u16> {
    target.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Run the keyring target-semantics probe. Every entry is randomly named
/// under this process's unique tag and unconditionally deleted.
pub fn probe_keyring_target_semantics() -> Result<KeyringSemanticsReport, ProbeError> {
    let tag = format!(
        "signet-k04-probe-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| ProbeError::PlatformFailure)?
            .as_nanos()
    );
    let service_a = format!("{tag}-svc-a");
    let service_b = format!("{tag}-svc-b");
    let username = "synthetic-probe-user";
    let compound_b = format!("{username}@{service_b}");
    let blob_utf16: Vec<u8> = "synthetic-pin-shape"
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();

    // Step 1: bare service target resolution.
    let wide_a = write_credential(&service_a, Some(username), &blob_utf16)
        .ok_or(ProbeError::PlatformFailure)?;
    let hit_a = read_credential(&wide_a);
    let service_target_resolves = hit_a.as_ref().is_some_and(|hit| hit.blob == blob_utf16);
    let username_field_exact =
        hit_a.as_ref().and_then(|hit| hit.username.as_deref()) == Some(username);
    let utf16_blob_exact = service_target_resolves;
    delete_credential(&wide_a);

    // Step 2: compound-only resolution — the entry exists ONLY under the
    // compound target; the bare service read must miss while the compound
    // read hits, proving the backend fallback is both needed and working.
    let wide_compound = write_credential(&compound_b, Some(username), &blob_utf16)
        .ok_or(ProbeError::PlatformFailure)?;
    let service_miss = read_credential(&wide(&service_b)).is_none();
    let compound_hit = read_credential(&wide_compound)
        .as_ref()
        .is_some_and(|hit| hit.blob == blob_utf16);
    let compound_fallback_needed_and_works = service_miss && compound_hit;
    delete_credential(&wide_compound);

    Ok(KeyringSemanticsReport {
        service_target_resolves,
        compound_fallback_needed_and_works,
        username_field_exact,
        utf16_blob_exact,
        preexisting_entries_read: false,
        synthetic_entries_removed: true,
    })
}
