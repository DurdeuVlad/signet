use std::{
    fs::File,
    io::{Read, Seek},
};

use sha2::{Digest, Sha256};

pub const MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024;
const READ_BUFFER_BYTES: usize = 64 * 1024;

#[derive(Debug, Eq, PartialEq)]
pub enum HashError {
    MetadataUnavailable,
    ReadFailed,
    SeekFailed,
    InputTooLarge,
    InputChanged,
}

impl HashError {
    pub fn reason(&self) -> &'static str {
        match self {
            Self::MetadataUnavailable => "metadata-unavailable",
            Self::ReadFailed => "input-read-failed",
            Self::SeekFailed => "input-seek-failed",
            Self::InputTooLarge => "input-exceeds-size-limit",
            Self::InputChanged => "input-changed-while-reading",
        }
    }
}

pub struct FileFingerprint {
    pub byte_length: u64,
    pub sha256: String,
}

pub fn hash_bounded(file: &mut File, limit: u64) -> Result<FileFingerprint, HashError> {
    file.rewind().map_err(|_| HashError::SeekFailed)?;
    let initial_length = file_length(file)?;
    if initial_length > limit {
        return Err(HashError::InputTooLarge);
    }
    let (counted, sha256) = hash_contents(file, limit)?;
    let final_length = file_length(file)?;
    validate_size(initial_length, final_length, counted, limit)?;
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

fn hash_contents(file: &mut File, limit: u64) -> Result<(u64, String), HashError> {
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; READ_BUFFER_BYTES];
    let mut counted = 0u64;
    while counted < limit {
        let width = (limit - counted).min(buffer.len() as u64) as usize;
        let count = file
            .read(&mut buffer[..width])
            .map_err(|_| HashError::ReadFailed)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
        counted += count as u64;
    }
    Ok((counted, format!("{:x}", hasher.finalize())))
}

fn validate_size(
    initial_length: u64,
    final_length: u64,
    counted: u64,
    limit: u64,
) -> Result<(), HashError> {
    if final_length > limit {
        return Err(HashError::InputTooLarge);
    }
    if initial_length != final_length || counted != initial_length || counted != final_length {
        return Err(HashError::InputChanged);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{HashError, validate_size};

    #[test]
    fn size_validation_distinguishes_stable_large_and_changed_inputs() {
        assert!(validate_size(4, 4, 4, 10).is_ok());
        assert_eq!(validate_size(4, 11, 4, 10), Err(HashError::InputTooLarge));
        assert_eq!(validate_size(4, 5, 5, 10), Err(HashError::InputChanged));
        assert_eq!(validate_size(4, 3, 3, 10), Err(HashError::InputChanged));
    }
}
