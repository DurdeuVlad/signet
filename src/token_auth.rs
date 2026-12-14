//! Token authentication ports (15.03): the authentication abstraction
//! real PKCS#11 login (08.04) will implement. The one-attempt discipline
//! is structural: a wrong PIN is never retried automatically, a locked
//! token is never circumvented, and no login outcome ever mutates a
//! stored credential. The fake port exists so the discipline is testable
//! before real token access exists.

/// Outcome of a single login attempt. Distinct cases matter: callers must
/// not collapse wrong-PIN, locked and unavailable into one failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthOutcome {
    Success,
    WrongPin,
    Locked,
    /// Real token authentication is not implemented (08.04 pending).
    Unavailable,
}

pub trait AuthPort {
    /// Exactly one login attempt. Implementations must never retry
    /// internally and never mutate any stored credential.
    fn login_once(&mut self, pin: &str) -> AuthOutcome;
}

/// Synthetic token for acceptance testing: one wrong PIN attempt at most.
/// After any wrong attempt the port reports locked for every further
/// attempt, simulating token PIN-lockout; a correct first attempt succeeds.
pub struct FakeAuthPort {
    correct_pin: String,
    locked: bool,
    attempts: u32,
}

impl FakeAuthPort {
    pub fn new(correct_pin: &str) -> Self {
        Self {
            correct_pin: correct_pin.to_string(),
            locked: false,
            attempts: 0,
        }
    }

    pub fn is_locked(&self) -> bool {
        self.locked
    }

    pub fn attempts(&self) -> u32 {
        self.attempts
    }
}

impl AuthPort for FakeAuthPort {
    fn login_once(&mut self, pin: &str) -> AuthOutcome {
        // Count every call including post-lock ones: instrumentation must
        // expose a retrying caller rather than hiding it behind the lock.
        self.attempts += 1;
        if self.locked {
            return AuthOutcome::Locked;
        }
        if pin == self.correct_pin {
            AuthOutcome::Success
        } else {
            // One wrong attempt locks the fake token: there is no second
            // chance, no fallback path and no credential side effect.
            self.locked = true;
            AuthOutcome::WrongPin
        }
    }
}

/// Real authentication is honestly unavailable until 08.04 — every call
/// reports it rather than pretending to reach hardware.
pub struct RealAuthPort;

impl AuthPort for RealAuthPort {
    fn login_once(&mut self, _pin: &str) -> AuthOutcome {
        AuthOutcome::Unavailable
    }
}
