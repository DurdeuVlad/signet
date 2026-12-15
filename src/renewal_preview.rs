//! Offline certificate-expiry and renewal-eligibility preview (slice
//! 09.01).
//!
//! The preview reads public certificate metadata through the platform
//! decoder, captures one UTC instant and reports the exact expiry
//! relationship. Renewal eligibility is `unknown` unless current
//! provider rules are fresh — and even then stays honest about
//! entitlement and identity data being unestablished offline. No
//! network, browser or token session is possible here: the module has
//! no such imports, so R02/R03 hold by construction.

use serde::Serialize;

/// Certificates close to expiry are surfaced distinctly inside this
/// policy window (days).
pub const EXPIRY_WINDOW_DAYS: i64 = 30;
/// A cached provider-rules statement is fresh for at most this long.
pub const RULES_FRESH_DAYS: i64 = 30;
const FILETIME_EPOCH_OFFSET_SECONDS: i64 = 11_644_473_600;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RenewalPreviewError {
    CertificateMalformed,
    /// Expiry could not be established from the certificate at all.
    ExpiryUnavailable,
}

impl RenewalPreviewError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::CertificateMalformed => "certificate-malformed",
            Self::ExpiryUnavailable => "certificate-expiry-unavailable",
        }
    }
}

/// Caller-supplied provider-rules snapshot. The retrieval date is
/// mandatory metadata — a rule without its date is no rule at all.
#[derive(Clone, Copy, Debug)]
pub struct ProviderRules {
    pub retrieved_at_epoch: u64,
}

/// A locally versioned provider-guidance statement: text captured from
/// the provider's public channel with its source URL and retrieval date.
/// Content is conservative by construction — guidance describes WHERE to
/// verify current instructions, never a claim that the procedure, price
/// or entitlement is current. Presented verbatim with provenance; the
/// reader judges currency through the displayed retrieval date.
#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct ProviderGuidance {
    pub provider: String,
    pub guidance: String,
    pub source_url: String,
    pub retrieved_at_epoch: u64,
    /// Days since retrieval at capture time — the staleness indicator.
    pub retrieval_age_days: i64,
    /// True when age exceeds the freshness window — guidance may be
    /// outdated and must be re-verified at the source.
    pub possibly_stale: bool,
}

/// The bundled, locally versioned provider statement. Conservative text:
/// it identifies the official channel and nothing more — no procedure,
/// price, entitlement or timeline is asserted because none was verified
/// at the retrieval date beyond the channel itself.
pub fn bundled_provider_guidance(captured_at_epoch: i64) -> ProviderGuidance {
    // Retrieval date of the evidence review in docs/xml-profile-evidence.md
    // and the renewal-source review: 2026-12-09T00:00:00Z.
    let retrieved = 1_797_926_400u64;
    let age_days = (captured_at_epoch - retrieved as i64).div_euclid(86_400);
    ProviderGuidance {
        provider: "DigiSign".into(),
        guidance: "Renewal is performed through the provider's official channel.                    Verify current instructions, requirements and any costs directly                    with the provider before acting; this statement does not establish                    eligibility, entitlement or current procedure."
            .into(),
        source_url: "https://digisign.ro/".into(),
        retrieved_at_epoch: retrieved,
        retrieval_age_days: age_days,
        possibly_stale: age_days > RULES_FRESH_DAYS,
    }
}

/// Endpoint disclosure for an explicit online lookup. The lookup itself
/// is a separate authorized act; a preview only ever DISCLOSES where it
/// would go. Nothing is sent — no identity data, certificate details,
/// PIN or payment information can flow because the disclosure carries
/// the bare URL and nothing else.
#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct OnlineLookupDisclosure {
    pub endpoint: String,
    pub method: String,
    pub data_sent: String,
    pub performed: bool,
}

pub fn disclose_online_lookup() -> OnlineLookupDisclosure {
    OnlineLookupDisclosure {
        endpoint: "https://digisign.ro/".into(),
        method: "HTTPS GET".into(),
        data_sent: "none — bare document request, no parameters, no identity or certificate data"
            .into(),
        performed: false,
    }
}

#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct RenewalPreview {
    /// SHA-256 of the exact certificate bytes inspected.
    pub certificate_sha256: String,
    /// Expiry as seconds since the Unix epoch, UTC.
    pub not_after_epoch: i64,
    /// The single UTC instant this preview was captured at.
    pub captured_at_epoch: i64,
    /// Signed days remaining — negative means already expired.
    pub days_remaining: i64,
    pub expiry_state: &'static str,
    /// Provider-rules freshness — the stale-information indicator.
    pub provider_rules: &'static str,
    /// Always `unknown` in this slice: even fresh rules cannot establish
    /// entitlement, identity standing or provider-side account state
    /// offline. The basis explains why.
    pub eligibility: &'static str,
    pub eligibility_basis: &'static str,
    /// Renewal status is never advanced by a preview.
    pub renewal_status: &'static str,
    /// Sourced provider guidance with provenance — always present.
    pub provider_guidance: ProviderGuidance,
    /// Present only when the caller explicitly requested an online
    /// lookup disclosure — never populated implicitly.
    pub online_lookup: Option<OnlineLookupDisclosure>,
    // Side-effect attestations — asserted, not implied.
    pub preview_network_access: bool,
    pub preview_browser_opened: bool,
    pub preview_token_session: bool,
    pub preview_persistent_write: bool,
}

fn filetime_to_epoch(filetime: i64) -> i64 {
    filetime / 10_000_000 - FILETIME_EPOCH_OFFSET_SECONDS
}

/// Certificate expiry extraction through the platform decoder.
fn certificate_not_after_epoch(der: &[u8]) -> Option<i64> {
    use windows_sys::Win32::Security::Cryptography::{
        CertCreateCertificateContext, CertFreeCertificateContext, PKCS_7_ASN_ENCODING,
        X509_ASN_ENCODING,
    };
    if der.is_empty() || der.len() > 16 * 1024 {
        return None;
    }
    let context = unsafe {
        CertCreateCertificateContext(
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            der.as_ptr(),
            der.len() as u32,
        )
    };
    if context.is_null() {
        return None;
    }
    let result = (|| {
        let info = unsafe { &*(*context).pCertInfo };
        let not_after = unsafe {
            (info.NotAfter.dwHighDateTime as i64) << 32 | info.NotAfter.dwLowDateTime as i64
        };
        if not_after <= 0 {
            return None;
        }
        Some(filetime_to_epoch(not_after))
    })();
    unsafe {
        CertFreeCertificateContext(context);
    }
    result
}

/// Build the offline renewal preview. Pure: no I/O beyond the decoder.
pub fn preview_renewal(
    certificate_der: &[u8],
    rules: Option<ProviderRules>,
    captured_at_epoch: i64,
) -> Result<RenewalPreview, RenewalPreviewError> {
    preview_renewal_full(certificate_der, rules, captured_at_epoch, false)
}

/// Full preview shape: `disclose_online` only attaches the endpoint
/// disclosure — it never performs contact.
pub fn preview_renewal_full(
    certificate_der: &[u8],
    rules: Option<ProviderRules>,
    captured_at_epoch: i64,
    disclose_online: bool,
) -> Result<RenewalPreview, RenewalPreviewError> {
    use sha2::Digest as _;
    let not_after = certificate_not_after_epoch(certificate_der)
        .ok_or(RenewalPreviewError::CertificateMalformed)?;
    let seconds_remaining = not_after - captured_at_epoch;
    let days_remaining = seconds_remaining.div_euclid(86_400);
    let expiry_state = if seconds_remaining < 0 {
        "expired"
    } else if days_remaining <= EXPIRY_WINDOW_DAYS {
        "expiring-within-window"
    } else {
        "valid-beyond-window"
    };
    let (rules_state, basis) = match rules {
        None => ("unavailable", "provider-rules-unavailable"),
        Some(rules) => {
            let age_days = (captured_at_epoch - rules.retrieved_at_epoch as i64).div_euclid(86_400);
            if age_days <= RULES_FRESH_DAYS {
                (
                    "current",
                    "entitlement-and-identity-not-established-offline",
                )
            } else {
                ("stale", "provider-rules-stale")
            }
        }
    };
    Ok(RenewalPreview {
        certificate_sha256: format!("{:x}", sha2::Sha256::digest(certificate_der)),
        not_after_epoch: not_after,
        captured_at_epoch,
        days_remaining,
        expiry_state,
        provider_rules: rules_state,
        eligibility: "unknown",
        eligibility_basis: basis,
        renewal_status: "not_started",
        provider_guidance: bundled_provider_guidance(captured_at_epoch),
        online_lookup: if disclose_online {
            Some(disclose_online_lookup())
        } else {
            None
        },
        preview_network_access: false,
        preview_browser_opened: false,
        preview_token_session: false,
        preview_persistent_write: false,
    })
}
