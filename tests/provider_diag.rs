//! Acceptance evidence for provider diagnostics (slice 13.02): missing
//! module, wrong architecture, absent token, ambiguous certificate and
//! clock errors are separate observations — never one conflated verdict.

#![cfg(windows)]

use signet::provider_diag::{ObservationKind, diagnose, pe_architecture, probe_module};

fn workspace(tag: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "signet-provdiag-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&path).unwrap();
    path
}

/// Minimal synthetic PE binary with a chosen machine type: MZ header,
/// e_lfanew at 0x3c, PE signature, machine field — enough for honest
/// header parsing without any executable content.
fn synthetic_pe(machine: u16) -> Vec<u8> {
    let mut bytes = vec![0u8; 0x200];
    bytes[0] = 0x4d; // M
    bytes[1] = 0x5a; // Z
    let pe_offset = 0x80usize;
    bytes[0x3c..0x40].copy_from_slice(&(pe_offset as u32).to_le_bytes());
    bytes[pe_offset..pe_offset + 4].copy_from_slice(&[0x50, 0x45, 0, 0]);
    bytes[pe_offset + 4..pe_offset + 6].copy_from_slice(&machine.to_le_bytes());
    bytes
}

fn kinds(observations: &[signet::provider_diag::Observation]) -> Vec<ObservationKind> {
    observations.iter().map(|o| o.kind).collect()
}

/// Missing module is its own observation — distinct from unreadable
/// or wrong-architecture states.
#[test]
fn missing_module_is_a_distinct_observation() {
    let dir = workspace("missing");
    let missing = dir.join("nonexistent.dll");
    let observations = probe_module(&missing);
    assert_eq!(kinds(&observations), vec![ObservationKind::ModuleMissing]);
}

/// x64 module matches this x64 test process; x86 module mismatches —
/// and both differ from the missing case.
#[test]
fn architecture_observations_are_exact() {
    let dir = workspace("arch");
    let x64_path = dir.join("module64.dll");
    let x86_path = dir.join("module32.dll");
    std::fs::write(&x64_path, synthetic_pe(0x8664)).unwrap();
    std::fs::write(&x86_path, synthetic_pe(0x014c)).unwrap();
    let x64_obs = probe_module(&x64_path);
    let x86_obs = probe_module(&x86_path);
    assert!(
        kinds(&x64_obs).contains(&ObservationKind::ArchitectureMatch),
        "x64 matches x64 process"
    );
    assert!(
        kinds(&x86_obs).contains(&ObservationKind::ArchitectureMismatch),
        "x86 mismatches x64 process — the classic provider-installation failure"
    );
    // Garbage bytes: unknown, never guessed.
    let garbage_path = dir.join("garbage.dll");
    std::fs::write(&garbage_path, b"not a PE file at all").unwrap();
    let garbage_obs = probe_module(&garbage_path);
    assert!(kinds(&garbage_obs).contains(&ObservationKind::ArchitectureUnknown));
    // Truncated PE: still unknown, no panic.
    let truncated_path = dir.join("truncated.dll");
    std::fs::write(&truncated_path, &synthetic_pe(0x8664)[..0x40]).unwrap();
    let truncated_obs = probe_module(&truncated_path);
    assert!(kinds(&truncated_obs).contains(&ObservationKind::ArchitectureUnknown));
}

/// Real-system evidence: an actual Windows system DLL parses as x64.
#[test]
fn real_system_binary_parses() {
    let system = std::path::Path::new(r"C:\Windows\System32\crypt32.dll");
    if system.exists() {
        let bytes = std::fs::read(system).expect("readable");
        assert_eq!(
            pe_architecture(&bytes),
            Some("x64"),
            "real system binary parses"
        );
    }
}

/// Token observations separate absent-token from ambiguous-certificate
/// from unique — the selection-critical distinctions.
#[test]
fn token_and_certificate_observations_are_separate() {
    use signet::provider_diag::token_observations;
    let absent = token_observations(false, 0);
    assert_eq!(kinds(&absent), vec![ObservationKind::TokenAbsent]);
    let ambiguous = token_observations(true, 3);
    assert_eq!(
        kinds(&ambiguous),
        vec![ObservationKind::CertificateAmbiguous]
    );
    let unique = token_observations(true, 1);
    assert_eq!(kinds(&unique), vec![ObservationKind::CertificateUnique]);
    // Zero certificates with a present token is ambiguous too — there is
    // nothing to select.
    let zero = token_observations(true, 0);
    assert_eq!(kinds(&zero), vec![ObservationKind::CertificateAmbiguous]);
}

/// The assembled diagnostic: clock observation present, attestations
/// all false — diagnostics never load, never open sessions, never write.
#[test]
fn assembled_diagnostic_is_read_only() {
    let dir = workspace("full");
    let module = dir.join("module.dll");
    std::fs::write(&module, synthetic_pe(0x8664)).unwrap();
    let report = diagnose(&[module], false, 0);
    let observation_kinds = kinds(&report.observations);
    assert!(observation_kinds.contains(&ObservationKind::ModulePresent));
    assert!(observation_kinds.contains(&ObservationKind::TokenAbsent));
    assert!(observation_kinds.contains(&ObservationKind::ClockObserved));
    assert!(
        !report.module_loaded,
        "diagnostics never load provider code"
    );
    assert!(!report.token_session);
    assert!(!report.persistent_write);
    // Structural: the module never calls LoadLibrary or any loader.
    let source =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/provider_diag.rs"))
            .unwrap();
    assert!(
        !source.contains("LoadLibrary"),
        "no library loading in diagnostics"
    );
    assert!(
        !source.contains("C_OpenSession") && !source.contains("C_Initialize"),
        "no PKCS11 session machinery"
    );
}

/// PE parsing is fail-closed: pathological e_lfanew values cannot
/// over-read or panic.
#[test]
fn pe_parsing_never_panics() {
    // e_lfanew pointing beyond the buffer.
    let mut evil = vec![0u8; 0x100];
    evil[0] = 0x4d;
    evil[1] = 0x5a;
    evil[0x3c..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(pe_architecture(&evil), None, "overflow offsets fail closed");
    assert_eq!(pe_architecture(&[]), None);
    assert_eq!(pe_architecture(&[0x4d]), None);
}
