//! Synthetic legacy-credential compatibility probing (slice 08.06):
//! establishes Windows Credential Manager target, persistence and
//! encoding behavior using throwaway synthetic entries ONLY. The
//! synthetic prefix is enforced at every operation boundary — reading,
//! writing or deleting a real legacy credential is structurally
//! impossible through this module, satisfying the acceptance bar that
//! tests never read the real legacy PIN.

#![cfg(windows)]

use windows_sys::Win32::Security::Credentials::{
    CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredFree, CredReadW,
    CredWriteW,
};

/// The mandatory prefix: only throwaway probe targets exist inside it.
pub const SYNTHETIC_PREFIX: &str = "signet-synth-probe-";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CredError {
    /// The target lacks the synthetic prefix — real credentials are
    /// never touched, in either direction.
    NonSyntheticTarget,
    TargetTooLong,
    WriteFailed,
    ReadFailed,
    DeleteFailed,
}

impl CredError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::NonSyntheticTarget => "cred-non-synthetic-target-never-touch-real",
            Self::TargetTooLong => "cred-target-too-long",
            Self::WriteFailed => "cred-write-failed",
            Self::ReadFailed => "cred-read-failed",
            Self::DeleteFailed => "cred-delete-failed",
        }
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn guard(target: &str) -> Result<(), CredError> {
    if !target.starts_with(SYNTHETIC_PREFIX) {
        return Err(CredError::NonSyntheticTarget);
    }
    if target.len() > 200 {
        return Err(CredError::TargetTooLong);
    }
    Ok(())
}

/// Write a synthetic generic credential with the exact field shape a
/// python-keyring WinVault entry carries: the target as the service
/// name, a username attribute, and the secret as the credential blob.
/// Persistence is local-machine — the class keyring selects — so the
/// probe verifies real persistence semantics rather than session-only.
pub fn write_synthetic(target: &str, username: &str, secret: &[u8]) -> Result<(), CredError> {
    guard(target)?;
    let target_wide = wide(target);
    let mut username_wide = wide(username);
    let credential = CREDENTIALW {
        Type: CRED_TYPE_GENERIC,
        TargetName: target_wide.as_ptr() as *mut u16,
        UserName: username_wide.as_mut_ptr(),
        CredentialBlobSize: secret.len() as u32,
        CredentialBlob: secret.as_ptr() as *mut u8,
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        ..unsafe { std::mem::zeroed() }
    };
    let written = unsafe { CredWriteW(&raw const credential, 0) };
    if written == 0 {
        return Err(CredError::WriteFailed);
    }
    Ok(())
}

/// Read back a synthetic credential blob. The guard applies to reads
/// exactly as to writes — the real legacy PIN is unreachable.
pub fn read_synthetic(target: &str) -> Result<Vec<u8>, CredError> {
    guard(target)?;
    let target_wide = wide(target);
    let mut credential_ptr: *mut CREDENTIALW = std::ptr::null_mut();
    let read = unsafe {
        CredReadW(
            target_wide.as_ptr(),
            CRED_TYPE_GENERIC,
            0,
            &mut credential_ptr,
        )
    };
    if read == 0 || credential_ptr.is_null() {
        return Err(CredError::ReadFailed);
    }
    let blob = unsafe {
        let credential = &*credential_ptr;
        std::slice::from_raw_parts(
            credential.CredentialBlob,
            credential.CredentialBlobSize as usize,
        )
        .to_vec()
    };
    unsafe {
        CredFree(credential_ptr as *const core::ffi::c_void);
    }
    Ok(blob)
}

/// Delete a synthetic credential — cleanup is part of the probe
/// contract: throwaway entries never persist past the test boundary.
pub fn delete_synthetic(target: &str) -> Result<(), CredError> {
    guard(target)?;
    let target_wide = wide(target);
    let deleted = unsafe { CredDeleteW(target_wide.as_ptr(), CRED_TYPE_GENERIC, 0) };
    if deleted == 0 {
        return Err(CredError::DeleteFailed);
    }
    Ok(())
}
