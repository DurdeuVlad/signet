//! Envelope and token encryption capability establishment (slice 06.01).
//!
//! The honest foundation every later encryption operation builds on:
//! which envelope profiles are supported, whether an appropriate token
//! encryption key exists, and the hard rule that a signing certificate
//! never implies encryption capability. The DigiSigner-compatible
//! envelope is unsupported until exact wire-format evidence exists —
//! guessing a format is worse than declaring none. Vendor fixtures and
//! live tokens are environment-gated evidence, reported as unavailable
//! rather than fabricated.

use crate::x509::{self, KeyUsage};

/// Envelope profile support states.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProfileSupport {
    /// CMS EnvelopedData with authenticated content encryption — the
    /// modern profile, implementable for synthetic recipients.
    CmsAuthenticated,
    /// The DigiSigner ONE vendor envelope. Exact wire format is
    /// undocumented and no disposable fixture has been analyzed — this
    /// is unsupported, not guessed. Cases E03/E07 remain evidence gates.
    DigisignerCompatible,
}

impl ProfileSupport {
    pub fn name(self) -> &'static str {
        match self {
            Self::CmsAuthenticated => "cms-authenticated",
            Self::DigisignerCompatible => "digisign-compatible",
        }
    }

    pub fn supported(self) -> bool {
        match self {
            Self::CmsAuthenticated => true,
            Self::DigisignerCompatible => false,
        }
    }

    /// Honest support statement for reports.
    pub fn note(self) -> &'static str {
        match self {
            Self::CmsAuthenticated => {
                "supported: authenticated CMS envelope for synthetic recipients"
            }
            Self::DigisignerCompatible => {
                "unsupported: vendor wire format unverified — no fixture evidence"
            }
        }
    }
}

/// All profiles in the registry, with their honest states.
pub fn profiles() -> Vec<ProfileSupport> {
    vec![
        ProfileSupport::CmsAuthenticated,
        ProfileSupport::DigisignerCompatible,
    ]
}

/// Whether one certificate is an appropriate encryption recipient or key
/// — the keyUsage-driven verdict. Never inferred from signing use.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CertificateEncryptionFitness {
    /// Encryption usage bits present.
    Fit,
    /// Signing-only certificate — the exact shape that must not infer.
    SigningOnly,
    /// No keyUsage extension — indeterminate, treated as unfit.
    Indeterminate,
    /// Certificate unparsable.
    Unsupported,
}

pub fn certificate_fitness(certificate: &[u8]) -> CertificateEncryptionFitness {
    let usage = x509::key_usage(certificate);
    if usage.encryption_capable() {
        return CertificateEncryptionFitness::Fit;
    }
    if usage.signing_only() {
        return CertificateEncryptionFitness::SigningOnly;
    }
    match usage {
        KeyUsage::Unsupported => CertificateEncryptionFitness::Unsupported,
        // Present but neither encryption nor signing bits, or absent
        // entirely — indeterminate either way.
        _ => CertificateEncryptionFitness::Indeterminate,
    }
}

/// One encryption-capable key as a token reports it: a stable key
/// identifier plus the mechanisms the token declares for it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TokenEncryptionKey {
    pub key_id: String,
    /// Mechanism labels, e.g. "rsa-oaep-sha256" — token-declared, never
    /// assumed. An empty list means the key cannot be used.
    pub mechanisms: Vec<String>,
}

/// The token discovery port: enumerate encryption-capable keys without
/// touching any private key operation. Real discovery is environment
/// gated; the fake port provides instrumented evidence.
pub trait TokenDiscoveryPort {
    fn encryption_keys(&mut self) -> Result<Vec<TokenEncryptionKey>, DiscoveryError>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DiscoveryError {
    /// No token present or discovery unavailable in this environment.
    Unavailable,
}

/// The capability report: profiles, token keys and the honest verdict.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapabilityReport {
    pub profiles: Vec<(&'static str, bool, &'static str)>,
    pub token_keys: Vec<TokenEncryptionKey>,
    /// Whether any usable token encryption key exists — a key with at
    /// least one declared mechanism.
    pub encryption_key_present: bool,
    /// Discovery environment note — real-token discovery unverified is
    /// reported, never hidden.
    pub environment_note: &'static str,
}

/// Establish capabilities through the given discovery port.
pub fn establish(port: &mut dyn TokenDiscoveryPort) -> CapabilityReport {
    let token_keys = port.encryption_keys().unwrap_or_default();
    let encryption_key_present = token_keys.iter().any(|key| !key.mechanisms.is_empty());
    CapabilityReport {
        profiles: profiles()
            .iter()
            .map(|profile| (profile.name(), profile.supported(), profile.note()))
            .collect(),
        token_keys,
        encryption_key_present,
        environment_note: "synthetic discovery evidence — real token encryption keys unverified",
    }
}

/// A fake discovery port for instrumented tests: scripted keys, counted
/// invocations — the same discipline as the signer fake.
pub struct FakeDiscoveryPort {
    pub scripted: Vec<TokenEncryptionKey>,
    pub invocations: usize,
    pub fail: bool,
}

impl FakeDiscoveryPort {
    pub fn new(scripted: Vec<TokenEncryptionKey>) -> Self {
        Self {
            scripted,
            invocations: 0,
            fail: false,
        }
    }
}

impl TokenDiscoveryPort for FakeDiscoveryPort {
    fn encryption_keys(&mut self) -> Result<Vec<TokenEncryptionKey>, DiscoveryError> {
        self.invocations += 1;
        if self.fail {
            return Err(DiscoveryError::Unavailable);
        }
        Ok(self.scripted.clone())
    }
}
