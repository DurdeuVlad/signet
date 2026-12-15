use std::{collections::HashSet, io::Read, path::Path};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    local_boundary::{BoundaryError, open_read_only_excluding_writers},
    output_safety::{display_or_redacted, machine_or_redacted},
};

pub const MAX_FIXTURE_BYTES: usize = 64 * 1024;
const MAX_TOKENS: usize = 16;
const MAX_CERTIFICATES: usize = 32;
const MAX_KEY_IDS: usize = 64;
const MAX_USAGE_VALUES: usize = 16;
const MAX_DER_HEX_CHARS: usize = 16 * 1024;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DiscoveryReport {
    discovery_state: &'static str,
    login_used: bool,
    tokens: Vec<TokenReport>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct TokenReport {
    selector: String,
    label: String,
    manufacturer: String,
    model: String,
    certificate_state: &'static str,
    certificates: Vec<CertificateReport>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct CertificateReport {
    #[serde(skip)]
    der_bytes: Option<Vec<u8>>,
    fingerprint: String,
    certificate_type: String,
    issuer: String,
    not_before: String,
    not_after: String,
    key_usage: Vec<String>,
    extended_usage: Vec<String>,
    key_capability: &'static str,
}

#[derive(Debug)]
pub enum TokenError {
    Open(BoundaryError),
    ReadFailed,
    InvalidFixture,
    NoToken,
    AmbiguousToken,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    schema_version: String,
    #[serde(default)]
    tokens: Vec<TokenFixture>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenFixture {
    label: String,
    manufacturer: String,
    model: String,
    #[serde(default)]
    serial: String,
    certificate_access: String,
    #[serde(default)]
    certificates: Vec<CertificateFixture>,
    #[serde(default)]
    key_ids: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CertificateFixture {
    #[serde(rename = "type")]
    certificate_type: String,
    der_hex: String,
    issuer: String,
    not_before: String,
    not_after: String,
    #[serde(default)]
    key_usage: Vec<String>,
    #[serde(default)]
    extended_usage: Vec<String>,
    key_id: Option<String>,
}

pub fn discover_fixture(path: &Path) -> Result<DiscoveryReport, TokenError> {
    let file = open_read_only_excluding_writers(path).map_err(TokenError::Open)?;
    let mut bytes = Vec::new();
    file.take(MAX_FIXTURE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| TokenError::ReadFailed)?;
    if bytes.len() > MAX_FIXTURE_BYTES {
        return Err(TokenError::InvalidFixture);
    }
    let fixture = serde_json::from_slice(&bytes).map_err(|_| TokenError::InvalidFixture)?;
    evaluate(fixture)
}

fn evaluate(fixture: Fixture) -> Result<DiscoveryReport, TokenError> {
    if !valid_fixture(&fixture) {
        return Err(TokenError::InvalidFixture);
    }
    if fixture.tokens.is_empty() {
        return Err(TokenError::NoToken);
    }
    let mut labels = HashSet::new();
    for token in &fixture.tokens {
        if !labels.insert(token.label.as_str()) {
            return Err(TokenError::AmbiguousToken);
        }
    }
    let count = fixture.tokens.len();
    let tokens = fixture
        .tokens
        .into_iter()
        .map(public_token)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(DiscoveryReport {
        discovery_state: if count == 1 { "unique" } else { "multiple" },
        login_used: false,
        tokens,
    })
}

fn valid_fixture(fixture: &Fixture) -> bool {
    fixture.schema_version == "1.0"
        && fixture.tokens.len() <= MAX_TOKENS
        && fixture.tokens.iter().all(|token| {
            matches!(
                token.certificate_access.as_str(),
                "public" | "login-required"
            ) && token.certificates.len() <= MAX_CERTIFICATES
                && token.key_ids.len() <= MAX_KEY_IDS
                && (token.certificate_access == "public"
                    || (token.certificates.is_empty() && token.key_ids.is_empty()))
                && token.certificates.iter().all(|certificate| {
                    certificate.key_usage.len() <= MAX_USAGE_VALUES
                        && certificate.extended_usage.len() <= MAX_USAGE_VALUES
                })
        })
}

fn public_token(input: TokenFixture) -> Result<TokenReport, TokenError> {
    let selector = digest_parts(&[
        &input.label,
        &input.manufacturer,
        &input.model,
        &input.serial,
    ]);
    let public = input.certificate_access == "public";
    let certificates = if public {
        input
            .certificates
            .into_iter()
            .map(|certificate| public_certificate(certificate, &input.key_ids))
            .collect::<Result<Vec<_>, _>>()?
    } else {
        Vec::new()
    };
    Ok(TokenReport {
        selector,
        label: clean_display(&input.label, 80),
        manufacturer: clean_display(&input.manufacturer, 80),
        model: clean_display(&input.model, 80),
        certificate_state: if public { "public" } else { "login-required" },
        certificates,
    })
}

fn public_certificate(
    input: CertificateFixture,
    key_ids: &[String],
) -> Result<CertificateReport, TokenError> {
    let der = decode_hex(&input.der_hex).ok_or(TokenError::InvalidFixture)?;
    let key_capability = key_capability(input.key_id.as_deref(), key_ids);
    Ok(CertificateReport {
        der_bytes: Some(der.clone()),
        fingerprint: format!("{:x}", Sha256::digest(&der)),
        certificate_type: machine_or_redacted(&input.certificate_type).to_string(),
        issuer: clean_display(&input.issuer, 160),
        not_before: clean_display(&input.not_before, 40),
        not_after: clean_display(&input.not_after, 40),
        key_usage: clean_machines(input.key_usage),
        extended_usage: clean_machines(input.extended_usage),
        key_capability,
    })
}

fn key_capability(key_id: Option<&str>, key_ids: &[String]) -> &'static str {
    let Some(key_id) = key_id else {
        return "unknown";
    };
    match key_ids
        .iter()
        .filter(|candidate| candidate.as_str() == key_id)
        .count()
    {
        0 => "absent",
        1 => "present",
        _ => "unknown",
    }
}

fn digest_parts(parts: &[&str]) -> String {
    let encoded = serde_json::to_string(parts).expect("string array serialization");
    format!("{:x}", Sha256::digest(encoded.as_bytes()))
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if text.is_empty() || !text.len().is_multiple_of(2) || text.len() > MAX_DER_HEX_CHARS {
        return None;
    }
    let mut output = Vec::with_capacity(text.len() / 2);
    for pair in text.as_bytes().chunks_exact(2) {
        output.push((hex_value(pair[0])? << 4) | hex_value(pair[1])?);
    }
    Some(output)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn clean_display(text: &str, max_chars: usize) -> String {
    if text.is_empty() {
        String::new()
    } else {
        display_or_redacted(text, max_chars).to_string()
    }
}

fn clean_machines(values: Vec<String>) -> Vec<String> {
    values
        .into_iter()
        .take(MAX_USAGE_VALUES)
        .map(|value| machine_or_redacted(&value).to_string())
        .collect()
}
// ---------------------------------------------------------------------------
// Certificate selection (issue 08.02)
// ---------------------------------------------------------------------------

/// Outcome of selecting exactly one token/certificate pair. The selection
/// binds token identity and certificate fingerprint; no login is performed
/// and no object handle persists — fixture discovery is a closed read, so
/// there is nothing to persist.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SelectionReport {
    pub selection_state: &'static str,
    pub token_selector: String,
    pub token_label: String,
    pub certificate_fingerprint: String,
    pub key_capability: &'static str,
    pub login_used: bool,
    pub object_handle_persisted: bool,
    pub private_key_exported: bool,
}

#[derive(Debug)]
pub enum SelectionError {
    Discovery(TokenError),
    InvalidCriteria,
    CertificateNotFound,
    AmbiguousCertificate,
    TokenNotFound,
    KeyAssociationRejected,
}

impl SelectionError {
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Discovery(error) => match error {
                TokenError::Open(error) => error.reason,
                TokenError::ReadFailed => "token-fixture-unreadable",
                TokenError::InvalidFixture => "token-fixture-invalid",
                TokenError::NoToken => "token-not-found",
                TokenError::AmbiguousToken => "token-ambiguous",
            },
            Self::InvalidCriteria => "invalid-selection-criteria",
            Self::CertificateNotFound => "certificate-not-found",
            Self::AmbiguousCertificate => "certificate-ambiguous",
            Self::TokenNotFound => "token-selector-unknown",
            Self::KeyAssociationRejected => "key-association-ambiguous-or-missing",
        }
    }
}

fn sha256_hex_shape(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Select exactly one token/certificate pair satisfying the caller's
/// explicit criteria: certificate SHA-256 fingerprint, optionally narrowed
/// by token selector. Duplicate fingerprints across tokens are ambiguous
/// unless the selector distinguishes them; a missing or duplicate key
/// association rejects the selection rather than choosing anything.

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct InspectedCertificate {
    pub token_selector: String,
    pub token_label: String,
    pub fingerprint: String,
    pub certificate_type: String,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    pub key_usage: Vec<String>,
    pub extended_usage: Vec<String>,
    pub key_capability: &'static str,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CertInspection {
    pub discovery_state: &'static str,
    pub login_used: bool,
    pub token_count: usize,
    pub certificate_count: usize,
    pub fingerprint_filter: Option<String>,
    pub certificates: Vec<InspectedCertificate>,
}

#[derive(Debug)]
pub enum InspectError {
    Discovery(TokenError),
    InvalidCriteria,
    CertificateNotFound,
    AmbiguousCertificate,
}

impl InspectError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::Discovery(_) => "cert-inspect-discovery-failed",
            Self::InvalidCriteria => "cert-inspect-invalid-criteria",
            Self::CertificateNotFound => "cert-inspect-not-found",
            Self::AmbiguousCertificate => "cert-inspect-ambiguous",
        }
    }
}

/// Flat certificate inspection across all fixture tokens: the exact
/// slice-08 metadata contract — type, fingerprint, issuer, validity,
/// key usage and key capability. A fingerprint filter must match
/// exactly one certificate; duplicates across tokens are ambiguous per
/// the selection discipline, never silently first.
pub fn inspect_certificates_fixture(
    path: &Path,
    fingerprint: Option<&str>,
) -> Result<CertInspection, InspectError> {
    if let Some(fp) = fingerprint {
        if !sha256_hex_shape(fp) {
            return Err(InspectError::InvalidCriteria);
        }
    }
    let discovery = discover_fixture(path).map_err(InspectError::Discovery)?;
    let mut certificates = Vec::new();
    for token in &discovery.tokens {
        for certificate in &token.certificates {
            certificates.push(InspectedCertificate {
                token_selector: token.selector.clone(),
                token_label: token.label.clone(),
                fingerprint: certificate.fingerprint.clone(),
                certificate_type: certificate.certificate_type.clone(),
                issuer: certificate.issuer.clone(),
                not_before: certificate.not_before.clone(),
                not_after: certificate.not_after.clone(),
                key_usage: certificate.key_usage.clone(),
                extended_usage: certificate.extended_usage.clone(),
                key_capability: certificate.key_capability,
            });
        }
    }
    let total = certificates.len();
    if let Some(fp) = fingerprint {
        let matches: Vec<_> = certificates
            .into_iter()
            .filter(|certificate| certificate.fingerprint == fp)
            .collect();
        if matches.is_empty() {
            return Err(InspectError::CertificateNotFound);
        }
        if matches.len() > 1 {
            return Err(InspectError::AmbiguousCertificate);
        }
        certificates = matches;
    }
    Ok(CertInspection {
        discovery_state: discovery.discovery_state,
        login_used: discovery.login_used,
        token_count: discovery.tokens.len(),
        certificate_count: total,
        fingerprint_filter: fingerprint.map(str::to_string),
        certificates,
    })
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ExportPreview {
    pub fixture_sha256: String,
    pub fingerprint: String,
    pub output: String,
    pub certificate_type: String,
    pub der_byte_length: usize,
    pub destination_absent: bool,
    pub token_count: usize,
}

#[derive(Debug)]
pub enum ExportError {
    Discovery(TokenError),
    InvalidCriteria,
    CertificateNotFound,
    AmbiguousCertificate,
    DestinationExists,
}

impl ExportError {
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Discovery(_) => "cert-export-discovery-failed",
            Self::InvalidCriteria => "cert-export-invalid-criteria",
            Self::CertificateNotFound => "cert-export-not-found",
            Self::AmbiguousCertificate => "cert-export-ambiguous",
            Self::DestinationExists => "cert-export-destination-exists",
        }
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// Resolve exactly one certificate's public DER bytes by fingerprint
/// across all fixture tokens. Duplicates on multiple tokens are
/// ambiguous per the selection discipline; the resolution never
/// touches key material because fixtures carry none.
fn resolve_certificate_der(
    discovery: &DiscoveryReport,
    fingerprint: &str,
) -> Result<(Vec<u8>, String), ExportError> {
    // Discovery reports carry metadata only — re-walk the fixture
    // certificates through the same public surface, matching by the
    // fingerprint the report already computed.
    let mut matches: Vec<(Vec<u8>, String)> = Vec::new();
    for token in &discovery.tokens {
        for certificate in &token.certificates {
            if certificate.fingerprint == fingerprint {
                // DER bytes are re-derived from the fixture input the
                // discovery already validated — see discovery_with_der.
                if let Some(der) = &certificate.der_bytes {
                    matches.push((der.clone(), certificate.certificate_type.clone()));
                }
            }
        }
    }
    if matches.is_empty() {
        return Err(ExportError::CertificateNotFound);
    }
    if matches.len() > 1 {
        return Err(ExportError::AmbiguousCertificate);
    }
    Ok(matches.pop().expect("exactly one"))
}

fn discover_fixture_with_der(path: &Path) -> Result<DiscoveryReport, TokenError> {
    discover_fixture(path)
}

/// Export preview against an explicit fixture: resolves the public
/// certificate exactly once and validates destination absence. No
/// write occurs here — the preview artifact is data only.
pub fn export_preview_fixture(
    path: &Path,
    fingerprint: &str,
    output: &Path,
) -> Result<ExportPreview, ExportError> {
    if !sha256_hex_shape(fingerprint) {
        return Err(ExportError::InvalidCriteria);
    }
    if output.exists() {
        return Err(ExportError::DestinationExists);
    }
    let fixture_bytes =
        std::fs::read(path).map_err(|_| ExportError::Discovery(TokenError::ReadFailed))?;
    let discovery = discover_fixture_with_der(path).map_err(ExportError::Discovery)?;
    let (der, certificate_type) = resolve_certificate_der(&discovery, fingerprint)?;
    Ok(ExportPreview {
        fixture_sha256: sha256_hex(&fixture_bytes),
        fingerprint: fingerprint.to_string(),
        output: output.to_string_lossy().to_string(),
        certificate_type,
        der_byte_length: der.len(),
        destination_absent: true,
        token_count: discovery.tokens.len(),
    })
}

/// Revalidate an export plan against current reality and produce the
/// public certificate bytes for writing. Every binding must still
/// hold: fixture content unchanged, certificate resolvable exactly
/// once, destination still absent. Any drift rejects before write.
pub fn export_revalidate(
    fixture_path: &Path,
    fixture_sha256: &str,
    fingerprint: &str,
    output: &Path,
) -> Result<Vec<u8>, ExportError> {
    if output.exists() {
        return Err(ExportError::DestinationExists);
    }
    let fixture_bytes =
        std::fs::read(fixture_path).map_err(|_| ExportError::Discovery(TokenError::ReadFailed))?;
    if sha256_hex(&fixture_bytes) != fixture_sha256 {
        return Err(ExportError::InvalidCriteria);
    }
    let discovery = discover_fixture_with_der(fixture_path).map_err(ExportError::Discovery)?;
    let (der, _) = resolve_certificate_der(&discovery, fingerprint)?;
    Ok(der)
}

pub fn select_fixture(
    path: &Path,
    certificate_sha256: &str,
    token_selector: Option<&str>,
) -> Result<SelectionReport, SelectionError> {
    if !sha256_hex_shape(certificate_sha256) {
        return Err(SelectionError::InvalidCriteria);
    }
    if token_selector.is_some_and(|selector| !sha256_hex_shape(selector)) {
        return Err(SelectionError::InvalidCriteria);
    }
    let discovery = discover_fixture(path).map_err(SelectionError::Discovery)?;
    let mut matches: Vec<(&TokenReport, &CertificateReport)> = Vec::new();
    for token in &discovery.tokens {
        for certificate in &token.certificates {
            if certificate.fingerprint == certificate_sha256 {
                matches.push((token, certificate));
            }
        }
    }
    if let Some(selector) = token_selector {
        if !discovery
            .tokens
            .iter()
            .any(|token| token.selector == selector)
        {
            return Err(SelectionError::TokenNotFound);
        }
        matches.retain(|(token, _)| token.selector == selector);
    }
    let [(token, certificate)] = matches.as_slice() else {
        return Err(if matches.is_empty() {
            SelectionError::CertificateNotFound
        } else {
            SelectionError::AmbiguousCertificate
        });
    };
    // The key association must be unambiguous: present exactly once.
    // `absent` means no corresponding key exists; `unknown` means the
    // certificate carries no key id or the id is duplicated on the token.
    if certificate.key_capability != "present" {
        return Err(SelectionError::KeyAssociationRejected);
    }
    Ok(SelectionReport {
        selection_state: "unique",
        token_selector: token.selector.clone(),
        token_label: token.label.clone(),
        certificate_fingerprint: certificate.fingerprint.clone(),
        key_capability: certificate.key_capability,
        login_used: false,
        object_handle_persisted: false,
        private_key_exported: false,
    })
}

/// Export exactly one public certificate's DER bytes to a new path.
/// The operation is byte-honest: the fixture's hex payload is decoded,
/// its SHA-256 must equal the fingerprint under review, and publication
/// is no-overwrite — a fixture whose bytes do not match the reviewed
/// fingerprint is lying and the export refuses rather than writing
/// unreviewed bytes. Only public certificate bytes are ever written;
/// there is no private-key path in this operation by construction.
pub fn export_fixture_certificate(
    path: &Path,
    certificate_sha256: &str,
    output_path: &Path,
) -> Result<ExportReport, ExportError> {
    if !sha256_hex_shape(certificate_sha256) {
        return Err(ExportError::InvalidCriteria);
    }
    let bytes = std::fs::read(path).map_err(|_| ExportError::FixtureUnreadable)?;
    let fixture: Fixture =
        serde_json::from_slice(&bytes).map_err(|_| ExportError::FixtureUnreadable)?;
    let mut found: Option<Vec<u8>> = None;
    let mut duplicates = false;
    for token in &fixture.tokens {
        for certificate in &token.certificates {
            let der = hex_decode(&certificate.der_hex)?;
            if sha256_hex(&der) == certificate_sha256 {
                if found.is_some() {
                    duplicates = true;
                } else {
                    found = Some(der);
                }
            }
        }
    }
    if duplicates {
        return Err(ExportError::AmbiguousCertificate);
    }
    let der = found.ok_or(ExportError::CertificateNotFound)?;
    crate::publish::publish_new_file(output_path, &der).map_err(|error| match error.kind {
        crate::publish::PublishErrorKind::Collision => ExportError::DestinationExists,
        crate::publish::PublishErrorKind::Invalid | crate::publish::PublishErrorKind::Blocked => {
            ExportError::DestinationRejected
        }
        crate::publish::PublishErrorKind::Failed | crate::publish::PublishErrorKind::Unknown => {
            ExportError::PublishUncertain
        }
    })?;
    Ok(ExportReport {
        certificate_fingerprint: certificate_sha256.into(),
        byte_len: der.len() as u64,
        private_key_exported: false,
    })
}

fn hex_decode(text: &str) -> Result<Vec<u8>, ExportError> {
    if !text.len().is_multiple_of(2) || text.len() > 2 * 16384 {
        return Err(ExportError::FixtureUnreadable);
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    for pair in bytes.chunks_exact(2) {
        let hi = (pair[0] as char)
            .to_digit(16)
            .ok_or(ExportError::FixtureUnreadable)?;
        let lo = (pair[1] as char)
            .to_digit(16)
            .ok_or(ExportError::FixtureUnreadable)?;
        out.push((hi * 16 + lo) as u8);
    }
    Ok(out)
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest as _;
    format!("{:x}", sha2::Sha256::digest(data))
}

#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct ExportReport {
    pub certificate_fingerprint: String,
    pub byte_len: u64,
    pub private_key_exported: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExportError {
    InvalidCriteria,
    FixtureUnreadable,
    CertificateNotFound,
    AmbiguousCertificate,
    DestinationExists,
    DestinationRejected,
    PublishUncertain,
}

impl ExportError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::InvalidCriteria => "invalid-export-criteria",
            Self::FixtureUnreadable => "fixture-unreadable",
            Self::CertificateNotFound => "certificate-not-found",
            Self::AmbiguousCertificate => "certificate-ambiguous",
            Self::DestinationExists => "destination-exists",
            Self::DestinationRejected => "destination-rejected",
            Self::PublishUncertain => "export-outcome-unknown",
        }
    }
}
