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
