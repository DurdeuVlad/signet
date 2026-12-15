use serde::Serialize;

pub const MAX_NETWORK_TARGETS: usize = 8;
pub const DEFAULT_CHECKS: &[LocalCheck] = &[
    LocalCheck::Pkcs11Module,
    LocalCheck::TokenVisibility,
    LocalCheck::CertificateSelection,
    LocalCheck::Clock,
    LocalCheck::TrustSource,
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalCheck {
    Pkcs11Module,
    TokenVisibility,
    CertificateSelection,
    Clock,
    TrustSource,
    OutputDirectory,
}

impl LocalCheck {
    pub fn parse_list(list: &str) -> Option<Vec<Self>> {
        if list.is_empty() {
            return None;
        }
        let mut selected = Vec::new();
        for id in list.split(',') {
            let check = match id {
                "pkcs11-module" => Self::Pkcs11Module,
                "token-visibility" => Self::TokenVisibility,
                "certificate-selection" => Self::CertificateSelection,
                "clock" => Self::Clock,
                "trust-source" => Self::TrustSource,
                "output-directory" => Self::OutputDirectory,
                _ => return None,
            };
            if selected.contains(&check) {
                return None;
            }
            selected.push(check);
        }
        Some(selected)
    }

    fn id(self) -> &'static str {
        match self {
            Self::Pkcs11Module => "pkcs11-module",
            Self::TokenVisibility => "token-visibility",
            Self::CertificateSelection => "certificate-selection",
            Self::Clock => "clock",
            Self::TrustSource => "trust-source",
            Self::OutputDirectory => "output-directory",
        }
    }

    fn description(self) -> &'static str {
        match self {
            Self::Pkcs11Module => {
                "Observe configured PKCS#11 module existence, architecture and signature status when available."
            }
            Self::TokenVisibility => {
                "Observe token visibility without logging in or accessing the PIN."
            }
            Self::CertificateSelection => {
                "Observe public certificate selection and validity dates without using the private key."
            }
            Self::Clock => "Observe the local clock and timezone.",
            Self::TrustSource => "Observe the configured trust source without changing trust.",
            Self::OutputDirectory => {
                "Observe configured output directory existence and requested writability."
            }
        }
    }

    fn side_effects(self) -> &'static str {
        match self {
            Self::OutputDirectory => {
                "none in preview; run may use a non-persistent operation-owned writability test only when requested"
            }
            _ => "none in preview; run would perform a read-only local observation",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkTarget(String);

impl NetworkTarget {
    pub fn parse(target: &str) -> Option<Self> {
        valid_display_target(target).then(|| Self(target.to_string()))
    }

    fn into_string(self) -> String {
        self.0
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DoctorPreview {
    pub checks_run: bool,
    pub network_mode: &'static str,
    pub network_contact: bool,
    pub network_authorization: &'static str,
    pub token_access: bool,
    pub token_login: bool,
    pub browser_launch: bool,
    pub persistent_write: bool,
    pub checks: Vec<CheckPreview>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CheckPreview {
    pub id: String,
    pub kind: &'static str,
    pub state: &'static str,
    pub readiness: &'static str,
    pub description: &'static str,
    pub data_sent: &'static str,
    pub target: String,
    pub side_effects: &'static str,
}

pub fn preview(checks: &[LocalCheck], targets: Vec<NetworkTarget>) -> DoctorPreview {
    let mut entries: Vec<CheckPreview> = checks
        .iter()
        .map(|check| CheckPreview {
            id: check.id().to_string(),
            kind: "local",
            state: "proposed-not-run",
            readiness: "indeterminate",
            description: check.description(),
            data_sent: "none outside the local machine",
            target: "local-machine".to_string(),
            side_effects: check.side_effects(),
        })
        .collect();
    entries.extend(targets.into_iter().enumerate().map(|(index, target)| {
        CheckPreview {
            id: format!("network-target-{}", index + 1),
            kind: "network",
            state: "proposed-not-run",
            readiness: "indeterminate",
            description: "Check availability and validate diagnostic evidence from the disclosed endpoint.",
            data_sent: "none in preview; any future probe must separately disclose its exact payload and must never send documents, PINs, private keys or full certificate subjects",
            target: target.into_string(),
            side_effects: "none in preview; a separately authorized run would perform a bounded network read",
        }
    }));
    DoctorPreview {
        checks_run: false,
        network_mode: "offline-default",
        network_contact: false,
        network_authorization: "separate-online-opt-in-required",
        token_access: false,
        token_login: false,
        browser_launch: false,
        persistent_write: false,
        checks: entries,
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DoctorRun {
    pub evaluation_time_utc: String,
    pub checks_run: bool,
    pub network_mode: &'static str,
    pub network_contact: bool,
    pub token_access: bool,
    pub token_login: bool,
    pub browser_launch: bool,
    pub persistent_write: bool,
    pub results: Vec<CheckResult>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CheckResult {
    pub id: String,
    pub kind: &'static str,
    pub status: &'static str,
    pub reason: &'static str,
    pub elapsed_millis: u64,
    pub next_step: &'static str,
    pub observations: Vec<String>,
}

fn result(
    id: &str,
    status: &'static str,
    reason: &'static str,
    elapsed: u64,
    next: &'static str,
    observations: Vec<String>,
) -> CheckResult {
    CheckResult {
        id: id.to_string(),
        kind: "local",
        status,
        reason,
        elapsed_millis: elapsed,
        next_step: next,
        observations,
    }
}

fn utc_now_string() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = now / 86400;
    let secs = now % 86400;
    let (mut y, mut d) = (1970i64, days as i64);
    loop {
        let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
        let year_days = if leap { 366 } else { 365 };
        if d < year_days {
            break;
        }
        d -= year_days;
        y += 1;
    }
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let months = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let mut m = 0usize;
    for (i, len) in months.iter().enumerate() {
        if d < *len as i64 {
            m = i + 1;
            break;
        }
        d -= *len as i64;
    }
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y,
        m,
        d + 1,
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

fn run_clock(elapsed: u64) -> CheckResult {
    result(
        "clock",
        "pass",
        "clock-observed",
        elapsed,
        "no action needed; the reference source is the local system clock only",
        vec![
            format!("utc={}", utc_now_string()),
            "reference=local-system-clock".to_string(),
        ],
    )
}

#[cfg(windows)]
fn certificate_observations() -> Result<Vec<String>, &'static str> {
    use std::ptr;
    use windows_sys::Win32::Security::Cryptography::{
        CERT_STORE_PROV_SYSTEM_W, CERT_SYSTEM_STORE_CURRENT_USER, CertCloseStore,
        CertEnumCertificatesInStore, CertFreeCertificateContext, CertOpenStore,
        PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
    };
    let store_name: Vec<u16> = "My".encode_utf16().chain(std::iter::once(0)).collect();
    let store = unsafe {
        CertOpenStore(
            CERT_STORE_PROV_SYSTEM_W,
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            0,
            CERT_SYSTEM_STORE_CURRENT_USER,
            store_name.as_ptr() as *const core::ffi::c_void,
        )
    };
    if store.is_null() {
        return Err("store-open-failed");
    }
    let mut count = 0u32;
    let mut valid = 0u32;
    let mut expired = 0u32;
    let mut context = ptr::null_mut();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    loop {
        context = unsafe { CertEnumCertificatesInStore(store, context) };
        if context.is_null() {
            break;
        }
        count += 1;
        unsafe {
            let info = (*context).pCertInfo;
            if !info.is_null() {
                let not_after = (*info).NotAfter.dwLowDateTime as u64
                    | ((*info).NotAfter.dwHighDateTime as u64) << 32;
                let not_before = (*info).NotBefore.dwLowDateTime as u64
                    | ((*info).NotBefore.dwHighDateTime as u64) << 32;
                let epoch_diff = 11644473600i64;
                let after_unix = (not_after as i64 / 10_000_000) - epoch_diff;
                let before_unix = (not_before as i64 / 10_000_000) - epoch_diff;
                if now >= before_unix && now <= after_unix {
                    valid += 1;
                } else {
                    expired += 1;
                }
            }
        }
    }
    if !context.is_null() {
        unsafe { CertFreeCertificateContext(context) };
    }
    unsafe { CertCloseStore(store, 0) };
    if count == 0 {
        return Err("no-public-certificates");
    }
    Ok(vec![
        format!("certificates={count}"),
        format!("currently-valid={valid}"),
        format!("expired-or-not-yet-valid={expired}"),
        "private-key-use=never-attempted".to_string(),
    ])
}

#[cfg(not(windows))]
fn certificate_observations() -> Result<Vec<String>, &'static str> {
    Err("unsupported-host")
}

fn run_certificate_selection(elapsed: u64) -> CheckResult {
    match certificate_observations() {
        Ok(observations) => {
            let all_expired = observations
                .iter()
                .any(|o| o.starts_with("currently-valid=0"));
            if all_expired {
                result(
                    "certificate-selection",
                    "fail",
                    "certificates-expired-or-not-yet-valid",
                    elapsed,
                    "renew or replace the signing certificate through the issuing provider; public visibility never implies signing capability",
                    observations,
                )
            } else {
                result(
                    "certificate-selection",
                    "pass",
                    "public-certificates-visible",
                    elapsed,
                    "public visibility is not signing capability; private-key signing is verified only by an authorized signing operation",
                    observations,
                )
            }
        }
        Err("no-public-certificates") => result(
            "certificate-selection",
            "fail",
            "no-public-certificates",
            elapsed,
            "install or enroll a signing certificate through the issuing provider before signing",
            vec![],
        ),
        Err(_) => result(
            "certificate-selection",
            "unknown",
            "certificate-observation-unavailable",
            elapsed,
            "the public certificate store could not be observed on this host; no repair is attempted",
            vec![],
        ),
    }
}

/// Execute the selected read-only local checks exactly once each against
/// one captured UTC evaluation time. Offline by construction: no network
/// machinery is referenced anywhere in this path. Checks whose observation
/// requires configuration or machinery that does not exist report honest
/// unknown rather than a fabricated verdict.
pub fn run(checks: &[LocalCheck]) -> DoctorRun {
    let evaluation_time = utc_now_string();
    let results = checks
        .iter()
        .map(|check| {
            let start = std::time::Instant::now();
            let elapsed = start.elapsed().as_millis() as u64;
            match check {
                LocalCheck::Clock => run_clock(elapsed),
                LocalCheck::CertificateSelection => run_certificate_selection(elapsed),
                LocalCheck::Pkcs11Module => result("pkcs11-module", "unknown", "module-not-configured", elapsed,
                    "no configuration machinery exists yet; when configuration lands, point it at the provider-supplied PKCS#11 module path", vec![]),
                LocalCheck::TokenVisibility => result("token-visibility", "unknown", "token-observation-unavailable", elapsed,
                    "live PKCS#11 discovery is not implemented; token visibility is never inferred from other checks and login is never attempted", vec![]),
                LocalCheck::TrustSource => result("trust-source", "unknown", "trust-source-not-configured", elapsed,
                    "no configured trust source exists yet; verification requires explicitly supplied anchors until configuration lands", vec![]),
                LocalCheck::OutputDirectory => result("output-directory", "unknown", "output-directory-not-configured", elapsed,
                    "no configured output directory exists; the non-persistent writability test runs only when a directory is both configured and explicitly requested", vec![]),
            }
        })
        .collect();
    DoctorRun {
        evaluation_time_utc: evaluation_time,
        checks_run: true,
        network_mode: "offline",
        network_contact: false,
        token_access: false,
        token_login: false,
        browser_launch: false,
        persistent_write: false,
        results,
    }
}

fn valid_display_target(target: &str) -> bool {
    let Some((scheme, rest)) = target.split_once("://") else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or_default();
    matches!(scheme, "http" | "https")
        && target.len() <= 512
        && target.is_ascii()
        && !target
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
        && !target.contains(['?', '#', '@', '\\', '"', '<', '>', '^', '`', '{', '|', '}'])
        && authority
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
        && authority
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':'))
        && valid_authority_port(authority)
}

fn valid_authority_port(authority: &str) -> bool {
    authority.split_once(':').is_none_or(|(_, port)| {
        !port.contains(':') && port.parse::<u16>().is_ok_and(|number| number > 0)
    })
}
