//! Signing performance (02.03): composes validated plan execution with
//! the incremental revision writer, detached CMS signing and the
//! no-overwrite publish path. Interruption after invocation is an
//! honest unknown outcome — never retried, since a retry could
//! double-sign. Trust is never claimed: the signature proves revision
//! integrity only, exactly what independent verification confirms.

use std::path::Path;

use crate::cms_sign::{CmsError, SyntheticSigner};
use crate::pdf_signwrite::{WriteError, embed_cms, prepare_revision};
use crate::publish::publish_new_file;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PerformOutcome {
    /// The output file was created exactly once with an embedded valid
    /// CMS. Signature bytes only — no key material exists outside the
    /// platform store, and even there it is ephemeral.
    Signed,
    /// Interruption or an ambiguous publish result after the signing
    /// invocation. Never retried automatically: the output may or may
    /// not exist, and a retry could produce two signed revisions.
    Unknown,
    /// The input document's structure is outside the supported subset.
    UnsupportedInput,
    /// Platform signing machinery failed honestly.
    SigningFailed,
}

/// Perform an authorized invisible signing: the input bytes are the
/// digest-bound bytes already validated by execute-path checks — they
/// are never re-read here. The output is published exactly once through
/// the no-overwrite atomic rename path.
pub fn perform_invisible_signing(
    input_bytes: &[u8],
    field_name: &str,
    output_path: &Path,
) -> PerformOutcome {
    let signer = match SyntheticSigner::generate() {
        Ok(signer) => signer,
        Err(CmsError::PlatformFailed(_, _) | CmsError::InvalidOutput | CmsError::InvalidInput) => {
            return PerformOutcome::SigningFailed;
        }
    };
    let signed = match sign_pdf_bytes(input_bytes, field_name, &signer) {
        Ok(bytes) => bytes,
        Err(SignBytesError::UnsupportedInput) => return PerformOutcome::UnsupportedInput,
        Err(SignBytesError::SigningFailed) => return PerformOutcome::SigningFailed,
    };
    // From here the signing invocation has happened: any publish
    // ambiguity is the unknown terminal state, never a retry.
    match publish_new_file(output_path, &signed) {
        Ok(()) => PerformOutcome::Signed,
        Err(_) => PerformOutcome::Unknown,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignBytesError {
    UnsupportedInput,
    SigningFailed,
}

/// In-memory signing core: produce the complete signed PDF bytes without
/// any filesystem decision. Batch execution depends on this separation —
/// publishing there is journal-controlled, never the signer's choice.
pub fn sign_pdf_bytes(
    input_bytes: &[u8],
    field_name: &str,
    signer: &SyntheticSigner,
) -> Result<Vec<u8>, SignBytesError> {
    let signing_time = pdf_time_now();
    let mut prepared = match prepare_revision(input_bytes, field_name, &signing_time) {
        Ok(prepared) => prepared,
        Err(WriteError::Unsupported | WriteError::InvalidFieldName) => {
            return Err(SignBytesError::UnsupportedInput);
        }
        Err(WriteError::RandomUnavailable) => return Err(SignBytesError::SigningFailed),
    };
    // Sign exactly the ranges the dictionary declares — both sides must
    // always agree, so they derive from the same source of truth.
    let [a, b, c, d] = prepared.byte_range;
    let first = &prepared.bytes[a as usize..(a + b) as usize];
    let second = &prepared.bytes[c as usize..(c + d) as usize];
    let cms = match signer.sign_detached(&[first, second]) {
        Ok(cms) => cms,
        Err(_) => return Err(SignBytesError::SigningFailed),
    };
    if embed_cms(&mut prepared, &cms).is_err() {
        return Err(SignBytesError::SigningFailed);
    }
    Ok(prepared.bytes)
}

/// Token-keyed in-memory signing core: identical byte-range discipline
/// to the synthetic path — the ranges signed are exactly what the
/// dictionary declares — but the CMS signature comes from the signing
/// port through the engine's exact input-form discipline. The document
/// signing time and the CMS signingTime derive from one clock reading
/// so they can never disagree. Nothing about publishing changes: this
/// produces bytes only.
pub fn sign_pdf_bytes_token(
    input_bytes: &[u8],
    field_name: &str,
    port: &mut impl crate::signer::SignerPort,
    cert_der: &[u8],
    expected_key_id: &str,
) -> Result<Vec<u8>, SignBytesError> {
    let signing_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let signing_time = {
        let (year, month, day, hour, minute, second) = civil_from_unix(signing_epoch);
        format!("D:{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z")
    };
    let mut prepared = match prepare_revision(input_bytes, field_name, &signing_time) {
        Ok(prepared) => prepared,
        Err(WriteError::Unsupported | WriteError::InvalidFieldName) => {
            return Err(SignBytesError::UnsupportedInput);
        }
        Err(WriteError::RandomUnavailable) => return Err(SignBytesError::SigningFailed),
    };
    let [a, b, c, d] = prepared.byte_range;
    let first = &prepared.bytes[a as usize..(a + b) as usize];
    let second = &prepared.bytes[c as usize..(c + d) as usize];
    let cms = match crate::cms_token::sign_detached_token(
        port,
        &[first, second],
        cert_der,
        signing_epoch,
        expected_key_id,
    ) {
        Ok(cms) => cms,
        Err(_) => return Err(SignBytesError::SigningFailed),
    };
    if embed_cms(&mut prepared, &cms).is_err() {
        return Err(SignBytesError::SigningFailed);
    }
    Ok(prepared.bytes)
}

/// Current UTC time in PDF date format `D:YYYYMMDDHHmmSSZ`. Charset is
/// exactly what the writer's validation accepts.
fn pdf_time_now() -> String {
    let epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let (year, month, day, hour, minute, second) = civil_from_unix(epoch);
    format!("D:{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z")
}

/// Civil UTC date-time from Unix seconds (Howard Hinnant's algorithm).
fn civil_from_unix(epoch: u64) -> (u64, u64, u64, u64, u64, u64) {
    let days = epoch / 86400;
    let seconds = epoch % 86400;
    let (hour, minute, second) = (seconds / 3600, (seconds / 60) % 60, seconds % 60);
    // Days since 1970-01-01 to civil date.
    let z = days as i64 + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    (year as u64, month, day, hour, minute, second)
}
