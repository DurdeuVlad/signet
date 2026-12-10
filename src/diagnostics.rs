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
