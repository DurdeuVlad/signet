use std::{fs::File, os::windows::fs::FileExt, path::Path};

use crate::local_boundary::{
    BoundaryError, FileObjectIdentity, file_object_identity, open_read_only_excluding_writers,
};

use sha2::{Digest, Sha256};

pub const MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024;
const READ_BUFFER_BYTES: usize = 64 * 1024;

#[derive(Debug)]
pub enum HashError {
    Open(BoundaryError),
    MetadataUnavailable,
    ReadFailed,
    InputTooLarge,
    InputChanged,
}

impl HashError {
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Open(error) => error.reason,
            Self::MetadataUnavailable => "metadata-unavailable",
            Self::ReadFailed => "input-read-failed",
            Self::InputTooLarge => "input-exceeds-64-mib",
            Self::InputChanged => "input-changed-while-reading",
        }
    }
}

pub struct FileFingerprint {
    pub byte_length: u64,
    pub sha256: String,
}

pub(crate) struct OpenFileFingerprint {
    pub fingerprint: FileFingerprint,
    pub identity: FileObjectIdentity,
    // Keep the object open so its file ID cannot be reused during batch comparison.
    _open_file: File,
}

/// ```compile_fail
/// use signet::file_hash::hash_bounded;
/// fn arbitrary(file: &std::fs::File) { hash_bounded(file); }
/// ```
pub fn hash_path(path: &Path) -> Result<FileFingerprint, HashError> {
    let file = open_read_only_excluding_writers(path).map_err(HashError::Open)?;
    hash_bounded(&file)
}

pub(crate) fn hash_path_identity(path: &Path) -> Result<OpenFileFingerprint, HashError> {
    let file = open_read_only_excluding_writers(path).map_err(HashError::Open)?;
    let fingerprint = hash_bounded(&file)?;
    let identity = file_object_identity(&file).map_err(|_| HashError::MetadataUnavailable)?;
    Ok(OpenFileFingerprint {
        fingerprint,
        identity,
        _open_file: file,
    })
}

fn hash_bounded(file: &File) -> Result<FileFingerprint, HashError> {
    let initial_length = file_length(file)?;
    if initial_length > MAX_INPUT_BYTES {
        return Err(HashError::InputTooLarge);
    }
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; READ_BUFFER_BYTES];
    let mut counted = 0u64;
    while counted < MAX_INPUT_BYTES {
        let width = (MAX_INPUT_BYTES - counted).min(buffer.len() as u64) as usize;
        let count = file
            .seek_read(&mut buffer[..width], counted)
            .map_err(|_| HashError::ReadFailed)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
        counted += count as u64;
    }
    let sha256 = format!("{:x}", hasher.finalize());
    let final_length = file_length(file)?;
    if final_length > MAX_INPUT_BYTES {
        return Err(HashError::InputTooLarge);
    }
    if initial_length != final_length || counted != final_length {
        return Err(HashError::InputChanged);
    }
    Ok(FileFingerprint {
        byte_length: counted,
        sha256,
    })
}

fn file_length(file: &File) -> Result<u64, HashError> {
    file.metadata()
        .map(|metadata| metadata.len())
        .map_err(|_| HashError::MetadataUnavailable)
}
