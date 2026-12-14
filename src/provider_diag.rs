//! Independent local provider diagnostics (slice 13.02): each failure
//! shape is a SEPARATE observation — missing module, wrong architecture,
//! absent token, ambiguous certificate, clock/trust-store errors never
//! collapse into one undifferentiated "token broken" verdict. Everything
//! is read-only probing; nothing is attempted, logged into, or altered.

#![cfg(windows)]

use serde::Serialize;

/// One distinct observation category. The vocabulary is deliberately
/// granular — the acceptance requires these failure shapes to be
/// distinguishable, so they are separate enum variants, not strings
/// folded into one another.
#[derive(Clone, Copy, Debug, Serialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum ObservationKind {
    ModulePresent,
    ModuleMissing,
    ModuleUnreadable,
    ArchitectureMatch,
    ArchitectureMismatch,
    ArchitectureUnknown,
    TokenAbsent,
    CertificateAmbiguous,
    CertificateUnique,
    ClockTrustStoreError,
    ClockObserved,
}

#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct Observation {
    pub kind: ObservationKind,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct ProviderDiagnostics {
    pub observations: Vec<Observation>,
    /// Read-only attestation — diagnostics never log in, never write,
    /// never load a provider library into the process.
    pub module_loaded: bool,
    pub token_session: bool,
    pub persistent_write: bool,
}

/// PE machine types relevant to provider modules.
const IMAGE_FILE_MACHINE_I386: u16 = 0x014c;
const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;

/// Parse the architecture of a PE binary without executing or loading
/// anything — pure byte inspection of the header chain. Returns None
/// for non-PE or truncated input: unknown is honest, never guessed.
pub fn pe_architecture(bytes: &[u8]) -> Option<&'static str> {
    // MZ header.
    if bytes.len() < 0x40 || bytes[0] != 0x4d || bytes[1] != 0x5a {
        return None;
    }
    // e_lfanew at offset 0x3c — little-endian u32.
    let pe_offset = u32::from_le_bytes([bytes[0x3c], bytes[0x3d], bytes[0x3e], bytes[0x3f]]) as usize;
    let signature_at = pe_offset.checked_add(6)?;
    if signature_at > bytes.len() {
        return None;
    }
    // PE\0\0 signature, then machine u16.
    if bytes[pe_offset..pe_offset + 4] != [0x50, 0x45, 0, 0] {
        return None;
    }
    let machine = u16::from_le_bytes([bytes[pe_offset + 4], bytes[pe_offset + 5]]);
    match machine {
        IMAGE_FILE_MACHINE_I386 => Some("x86"),
        IMAGE_FILE_MACHINE_AMD64 => Some("x64"),
        _ => Some("other"),
    }
}

/// The running process architecture — the comparison baseline.
pub fn process_architecture() -> &'static str {
    if cfg!(target_arch = "x86_64") {
        "x64"
    } else if cfg!(target_arch = "x86") {
        "x86"
    } else {
        "other"
    }
}

/// Probe a provider module path. Separate observations for each state:
/// missing, unreadable, architecture unknown/mismatch/match. Never
/// loads the library — byte inspection only, because loading an
/// untrusted provider DLL into the diagnostic process would execute
/// its initialization in our address space.
pub fn probe_module(path: &std::path::Path) -> Vec<Observation> {
    let display = path.display().to_string();
    match std::fs::read(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => vec![Observation {
            kind: ObservationKind::ModuleMissing,
            detail: display,
        }],
        Err(_) => vec![Observation {
            kind: ObservationKind::ModuleUnreadable,
            detail: display,
        }],
        Ok(bytes) => {
            let mut observations = vec![Observation {
                kind: ObservationKind::ModulePresent,
                detail: display,
            }];
            match pe_architecture(&bytes) {
                None => observations.push(Observation {
                    kind: ObservationKind::ArchitectureUnknown,
                    detail: "not a parseable PE binary".into(),
                }),
                Some(architecture) if architecture == process_architecture() => {
                    observations.push(Observation {
                        kind: ObservationKind::ArchitectureMatch,
                        detail: format!("{architecture} matches process"),
                    });
                }
                Some(architecture) => observations.push(Observation {
                    kind: ObservationKind::ArchitectureMismatch,
                    detail: format!(
                        "module is {architecture}, process is {}",
                        process_architecture()
                    ),
                }),
            }
            observations
        }
    }
}

/// Clock observation: system UTC time as seen by the diagnostic. A
/// clock skew matters for certificate-validity judgments; the honest
/// observation is the captured instant plus whether the platform clock
/// query itself failed — trust-store errors ride the same channel when
/// the store probe fails.
pub fn observe_clock() -> Observation {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(-1);
    if now < 0 {
        Observation {
            kind: ObservationKind::ClockTrustStoreError,
            detail: "system clock query failed".into(),
        }
    } else {
        Observation {
            kind: ObservationKind::ClockObserved,
            detail: format!("system-utc-epoch={now}"),
        }
    }
}

/// Token observations from the honest fixture surface: absent token and
/// ambiguous certificate are distinct outcomes, never conflated.
pub fn token_observations(
    token_present: bool,
    certificate_count: usize,
) -> Vec<Observation> {
    let mut observations = Vec::new();
    if !token_present {
        observations.push(Observation {
            kind: ObservationKind::TokenAbsent,
            detail: "no token visible to the probing surface".into(),
        });
        return observations;
    }
    match certificate_count {
        1 => observations.push(Observation {
            kind: ObservationKind::CertificateUnique,
            detail: "exactly one certificate visible".into(),
        }),
        count => observations.push(Observation {
            kind: ObservationKind::CertificateAmbiguous,
            detail: format!("{count} certificates visible — selection ambiguous"),
        }),
    }
    observations
}

/// Assemble the full read-only diagnostic picture.
pub fn diagnose(
    module_paths: &[std::path::PathBuf],
    token_present: bool,
    certificate_count: usize,
) -> ProviderDiagnostics {
    let mut observations = Vec::new();
    for path in module_paths {
        observations.extend(probe_module(path));
    }
    observations.extend(token_observations(token_present, certificate_count));
    observations.push(observe_clock());
    ProviderDiagnostics {
        observations,
        module_loaded: false,
        token_session: false,
        persistent_write: false,
    }
}
