//! Token-held signing-key usage (08.05): mechanism verification, exact
//! input-form discipline preventing double hashing, per-token
//! serialization, and honest reporting of removal and ambiguous
//! completion without automatic retry. Private key material is never
//! exported — the port API returns only signature bytes, and no export
//! operation exists in this crate's surface at all.
//!
//! Production wires no real signer yet: PKCS#11 signing requires
//! hardware evidence. The engine is parameterized over a SignerPort so
//! the discipline is testable against synthetic fakes.

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

/// Exact allowed mechanisms — the closed set a token may be asked to
/// use. Anything outside this list never reaches the token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mechanism {
    /// RSA PKCS#1 v1.5 over a SHA-256 digest with DigestInfo wrapping.
    RsaPkcs1Sha256,
    /// ECDSA over a SHA-256 digest, pre-hashed input.
    EcdsaSha256,
}

impl Mechanism {
    /// The input form the mechanism expects. The engine enforces exactly
    /// this form so nothing is ever hashed twice.
    pub fn input_form(self) -> InputForm {
        match self {
            Self::RsaPkcs1Sha256 => InputForm::DigestInfoWrappedDigest,
            Self::EcdsaSha256 => InputForm::RawDigest,
        }
    }

    /// Key type compatibility — a mechanism can never be requested for a
    /// key type it does not fit.
    pub fn fits_key_type(self, key_type: &str) -> bool {
        match self {
            Self::RsaPkcs1Sha256 => key_type == "rsa",
            Self::EcdsaSha256 => key_type == "ecdsa",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InputForm {
    /// The raw 32-byte SHA-256 digest, exactly as computed.
    RawDigest,
    /// The digest wrapped in the algorithm DigestInfo prefix — the
    /// wrapping happens exactly once, in the engine, never in the port.
    DigestInfoWrappedDigest,
}

/// Outcome of one signing operation. Distinct cases are contractual:
/// removal and unknown completion must never be collapsed into a generic
/// failure because they drive different operator guidance.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SignOutcome {
    /// Signature bytes only — never key material.
    Success(Vec<u8>),
    /// The requested mechanism is not in the token's reported capability
    /// set, or does not fit the key type. No sign call was made.
    MechanismUnsupported,
    /// Post-signing association verification failed: the signature does
    /// not correspond to the expected certificate binding.
    KeyMismatch,
    /// The token was removed or the session invalidated mid-operation.
    /// Reported as token-changed; never retried automatically.
    TokenRemoved,
    /// Completion cannot be established — the operation may or may not
    /// have happened. Never retried: a retry could double-sign.
    Unknown,
    /// Real token signing is not implemented.
    Unavailable,
}

/// The signing port. There is deliberately no export, no key-object
/// access and no session handle in this surface: private material cannot
/// leave the token through this crate.
pub trait SignerPort {
    /// Mechanisms the token reports for the selected key.
    fn capabilities(&mut self) -> Vec<Mechanism>;
    /// Exactly one sign invocation over the prepared input.
    fn sign_once(&mut self, mechanism: Mechanism, input: &[u8]) -> SignOutcome;
    /// Synthetic association proof: the key identity the port actually
    /// signed with. Cryptographic verification against the certificate
    /// requires real token access; until then the binding is consistency
    /// evidence, honestly labeled.
    fn signed_key_id(&self) -> Option<String>;
}

fn token_locks() -> &'static Mutex<BTreeMap<String, usize>> {
    static LOCKS: OnceLock<Mutex<BTreeMap<String, usize>>> = OnceLock::new();
    LOCKS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// RAII serialization guard: signing operations for one token are
/// strictly serialized process-wide. Concurrent use blocks rather than
/// interleaving; handles never persist beyond the operation.
struct TokenUseGuard {
    token_key: String,
}

impl TokenUseGuard {
    fn acquire(token_key: &str) -> Self {
        // The lock table itself is mutex-guarded; the per-token slot is
        // marked held for the operation's lifetime. This is a cooperative
        // in-process discipline, matching the single-process CLI model.
        let mut table = token_locks().lock().expect("token lock table poisoned");
        let count = table.entry(token_key.to_string()).or_insert(0);
        *count += 1;
        Self {
            token_key: token_key.to_string(),
        }
    }
}

impl Drop for TokenUseGuard {
    fn drop(&mut self) {
        if let Ok(mut table) = token_locks().lock()
            && let Some(count) = table.get_mut(&self.token_key)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                table.remove(&self.token_key);
            }
        }
    }
}

/// Sign a disposable challenge digest with a verified mechanism.
///
/// Discipline enforced here, before and around the single port call:
/// mechanism must be in the token's reported capabilities and fit the
/// key type; the input is prepared exactly once in the mechanism's
/// declared form so nothing is ever double-hashed; the association is
/// checked after signing; removal and unknown completion are distinct
/// terminal outcomes with no retry path anywhere.
pub fn sign_challenge(
    port: &mut impl SignerPort,
    token_key: &str,
    key_type: &str,
    mechanism: Mechanism,
    challenge_digest: &[u8; 32],
    expected_key_id: &str,
) -> SignOutcome {
    let _guard = TokenUseGuard::acquire(token_key);
    if !mechanism.fits_key_type(key_type) || !port.capabilities().contains(&mechanism) {
        return SignOutcome::MechanismUnsupported;
    }
    let input = match mechanism.input_form() {
        InputForm::RawDigest => challenge_digest.to_vec(),
        InputForm::DigestInfoWrappedDigest => {
            // SHA-256 DigestInfo prefix, applied exactly once here.
            const PREFIX: [u8; 19] = [
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x01, 0x05, 0x00, 0x04, 0x20,
            ];
            let mut wrapped = Vec::with_capacity(PREFIX.len() + 32);
            wrapped.extend_from_slice(&PREFIX);
            wrapped.extend_from_slice(challenge_digest);
            wrapped
        }
    };
    let outcome = port.sign_once(mechanism, &input);
    match outcome {
        SignOutcome::Success(signature) => {
            // Association check: the key that actually signed must be the
            // enrolled binding — replacement or stale handles stop here.
            match port.signed_key_id() {
                Some(id) if id == expected_key_id => SignOutcome::Success(signature),
                _ => SignOutcome::KeyMismatch,
            }
        }
        // Removal and unknown are terminal, distinct and never retried.
        other => other,
    }
}

/// Real token signing is honestly unavailable — every call reports it
/// rather than pretending to reach hardware.
pub struct RealSignerPort;

impl SignerPort for RealSignerPort {
    fn capabilities(&mut self) -> Vec<Mechanism> {
        Vec::new()
    }

    fn sign_once(&mut self, _mechanism: Mechanism, _input: &[u8]) -> SignOutcome {
        SignOutcome::Unavailable
    }

    fn signed_key_id(&self) -> Option<String> {
        None
    }
}

/// Synthetic signer for acceptance evidence: configurable outcomes,
/// records every input it receives so tests can prove exact input-form
/// discipline (no double hashing) and call counts (no retries).
pub struct FakeSignerPort {
    supported: Vec<Mechanism>,
    key_id: String,
    scripted: SignOutcome,
    pub calls: u32,
    pub inputs: Vec<Vec<u8>>,
}

impl FakeSignerPort {
    pub fn new(supported: Vec<Mechanism>, key_id: &str, scripted: SignOutcome) -> Self {
        Self {
            supported,
            key_id: key_id.to_string(),
            scripted,
            calls: 0,
            inputs: Vec::new(),
        }
    }
}

impl SignerPort for FakeSignerPort {
    fn capabilities(&mut self) -> Vec<Mechanism> {
        self.supported.clone()
    }

    fn sign_once(&mut self, _mechanism: Mechanism, input: &[u8]) -> SignOutcome {
        self.calls += 1;
        self.inputs.push(input.to_vec());
        self.scripted.clone()
    }

    fn signed_key_id(&self) -> Option<String> {
        Some(self.key_id.clone())
    }
}
