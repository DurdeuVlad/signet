//! Private authentication flow (08.04): exactly one token login attempt,
//! save-after-success ordering, and structural preservation of stored
//! credentials on failure. The flow is parameterized over an AuthPort so
//! the discipline is testable with the synthetic fake; production wires
//! the real port, which honestly reports unavailable until PKCS#11 login
//! is implemented.
//!
//! Contract: one wrong PIN causes at most one login attempt — the flow
//! performs a single `login_once` call and contains no retry loop. A
//! stored credential is never deleted or mutated by a login outcome.
//! PIN saving happens only after a successful login and explicit
//! operator consent; a storage failure is reported honestly rather
//! than claiming persisted auth.

use crate::token_auth::{AuthOutcome, AuthPort};
use crate::vault::Vault;

/// Outcome of exactly one login attempt. No storage semantics here —
/// login and persistence are separate, ordered steps.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LoginOutcome {
    Success,
    /// Wrong PIN: one attempt happened; nothing was stored or deleted.
    WrongPin,
    /// Token locked: no retry; credential preserved.
    Locked,
    /// Real authentication is not implemented — honest unavailability.
    Unavailable,
    /// The referenced token record does not exist.
    TokenUnknown,
}

/// Attempt exactly one login with an explicitly supplied PIN. Performs
/// no vault read or write beyond existence validation — wrong or locked
/// outcomes structurally cannot mutate a stored credential because this
/// function never mutates the vault at all.
pub fn login_attempt(token_exists: bool, pin: &str, port: &mut impl AuthPort) -> LoginOutcome {
    if !token_exists {
        return LoginOutcome::TokenUnknown;
    }
    // Exactly one attempt — there is no loop, no fallback path, and no
    // second call on any branch of this match.
    match port.login_once(pin) {
        AuthOutcome::Success => LoginOutcome::Success,
        AuthOutcome::WrongPin => LoginOutcome::WrongPin,
        AuthOutcome::Locked => LoginOutcome::Locked,
        AuthOutcome::Unavailable => LoginOutcome::Unavailable,
    }
}

/// Attempt exactly one login with the already-stored credential. The
/// vault is only read, never written — a rejected stored PIN is
/// preserved, never automatically deleted or retried.
pub fn login_with_stored(vault: &Vault, token_id: &str, port: &mut impl AuthPort) -> LoginOutcome {
    let Some(mut pin) = vault.pin_value(token_id) else {
        return LoginOutcome::TokenUnknown;
    };
    let outcome = login_attempt(true, &pin, port);
    zeroize(&mut pin);
    outcome
}

/// Persist a PIN after successful login and explicit consent. Returns
/// false when storage fails — callers must report that authentication
/// is not persisted rather than claiming it.
pub fn persist_pin(vault: &mut Vault, token_id: &str, pin: &str) -> bool {
    vault.set_pin(token_id, pin).is_ok() && vault.save().is_ok()
}

/// Scrub a PIN buffer before dropping it. Best-effort: copies inside
/// terminal line discipline or library internals are outside reach, but
/// the owned heap buffer must not retire with plaintext intact.
fn zeroize(pin: &mut String) {
    unsafe {
        std::ptr::write_bytes(pin.as_mut_ptr(), 0, pin.len());
    }
}

/// Interactive outcome surface for the private console. Static strings
/// only — the PIN, its length and token secrets never appear.
pub enum AuthReport {
    SavedAndAuthenticated,
    AuthenticatedNotStored,
    AuthenticatedNotPersisted,
    Rejected,
    LockedReport,
    UnavailableReport,
    Cancelled,
    NoTokens,
    VaultUnavailable,
}

/// Run the private interactive authentication flow. Input is hidden and
/// exclusively local — no flags, pipes, environment or MCP surface can
/// carry a PIN. Exactly one login attempt happens per run.
pub fn run_with_prompt<F>(
    directory: &std::path::Path,
    port: &mut impl AuthPort,
    prompt: &mut F,
) -> AuthReport
where
    F: FnMut(&str) -> Result<String, crate::identity::CatalogError>,
{
    let note = |prompt: &mut F, text: &str, report: AuthReport| {
        let _ = prompt(&format!(
            "{text}
Press Enter to continue."
        ));
        report
    };
    let vault = match crate::vault::load(directory) {
        Ok(vault) => vault,
        Err(crate::vault::VaultError::Corrupt) => {
            return note(
                prompt,
                "The private vault is corrupted or no longer readable under this account. Nothing was changed.",
                AuthReport::VaultUnavailable,
            );
        }
        Err(_) => {
            return note(
                prompt,
                "The private vault is unavailable. Nothing was changed.",
                AuthReport::VaultUnavailable,
            );
        }
    };
    let ids = vault.token_ids();
    if ids.is_empty() {
        return note(
            prompt,
            "No tokens are enrolled. Link a token through identity setup first.",
            AuthReport::NoTokens,
        );
    }
    let mut menu = String::from(
        "Select a token number to authenticate (hidden; empty cancels):
",
    );
    for (index, id) in ids.iter().enumerate() {
        if let Some((selector, provider)) = vault.token_summary(id) {
            use std::fmt::Write as _;
            let short = selector.chars().take(12).collect::<String>();
            let _ = write!(menu, "{}. {short}... ({provider})", index + 1);
            menu.push_str("\r\n");
        }
    }
    let choice = match prompt(&menu) {
        Ok(choice) => choice,
        Err(_) => return AuthReport::Cancelled,
    };
    if choice.is_empty() {
        return AuthReport::Cancelled;
    }
    let Ok(index) = choice.trim().parse::<usize>() else {
        return note(
            prompt,
            "Not a number. Nothing was changed.",
            AuthReport::Cancelled,
        );
    };
    let Some(token_id) = index.checked_sub(1).and_then(|zero| ids.get(zero)).cloned() else {
        return note(
            prompt,
            "No token with that number. Nothing was changed.",
            AuthReport::Cancelled,
        );
    };
    if vault.has_pin(&token_id) {
        let _ = prompt(
            "A saved credential exists for this token; authenticating with it. Press Enter to continue.",
        );
        return report_outcome(login_with_stored(&vault, &token_id, port), prompt, true);
    }
    let pin = match prompt("Token PIN (hidden; empty cancels; exactly one login attempt): ") {
        Ok(pin) => pin,
        Err(_) => return AuthReport::Cancelled,
    };
    if pin.is_empty() {
        return note(
            prompt,
            "Empty input. No login was attempted.",
            AuthReport::Cancelled,
        );
    }
    let outcome = login_attempt(true, &pin, port);
    if outcome != LoginOutcome::Success {
        let mut pin = pin;
        zeroize(&mut pin);
        return report_outcome(outcome, prompt, false);
    }
    // Login succeeded — informed, explicit consent before storing. The
    // same-user exposure limitation is stated every time.
    let consent = prompt(
        "Login succeeded. Store the PIN encrypted under this Windows user account? Any process running as this user, including an agent, could potentially use it. Type YES to store: ",
    )
    .unwrap_or_default();
    if consent.trim() != "YES" {
        let mut pin = pin;
        zeroize(&mut pin);
        return note(
            prompt,
            "Authenticated. The PIN was not stored.",
            AuthReport::AuthenticatedNotStored,
        );
    }
    let mut pin = pin;
    let mut vault = match crate::vault::load(directory) {
        Ok(vault) => vault,
        Err(_) => {
            // This is the worst path to leak: the PIN is confirmed good.
            zeroize(&mut pin);
            return note(
                prompt,
                "Authenticated, but the vault became unavailable. The PIN was not persisted.",
                AuthReport::AuthenticatedNotPersisted,
            );
        }
    };
    let stored = persist_pin(&mut vault, &token_id, &pin);
    zeroize(&mut pin);
    if stored {
        note(
            prompt,
            "Authenticated; PIN stored encrypted under this account.",
            AuthReport::SavedAndAuthenticated,
        )
    } else {
        note(
            prompt,
            "Authenticated, but storing the credential failed. It was not persisted.",
            AuthReport::AuthenticatedNotPersisted,
        )
    }
}

fn report_outcome<F>(outcome: LoginOutcome, prompt: &mut F, stored: bool) -> AuthReport
where
    F: FnMut(&str) -> Result<String, crate::identity::CatalogError>,
{
    let note = |prompt: &mut F, text: &str, report: AuthReport| {
        let _ = prompt(&format!(
            "{text}
Press Enter to continue."
        ));
        report
    };
    match outcome {
        LoginOutcome::Success if stored => note(
            prompt,
            "Authenticated with the stored credential.",
            AuthReport::SavedAndAuthenticated,
        ),
        LoginOutcome::Success => note(prompt, "Authenticated.", AuthReport::AuthenticatedNotStored),
        LoginOutcome::WrongPin => note(
            prompt,
            "The PIN was rejected. Exactly one attempt was made; nothing was stored, deleted or retried. A stored credential may be stale — replace or remove it explicitly through identity setup.",
            AuthReport::Rejected,
        ),
        LoginOutcome::Locked => note(
            prompt,
            "The token is locked. No further attempt was made; nothing was changed.",
            AuthReport::LockedReport,
        ),
        LoginOutcome::Unavailable => note(
            prompt,
            "Real token authentication is not implemented in this version. No login was attempted.",
            AuthReport::UnavailableReport,
        ),
        LoginOutcome::TokenUnknown => note(
            prompt,
            "The token record is unavailable. Nothing was changed.",
            AuthReport::Cancelled,
        ),
    }
}

/// Terminal entry point: non-interactive input is refused before any
/// prompt — no pipe, file or redirection can carry a PIN.
pub fn run(
    directory: &std::path::Path,
    port: &mut impl AuthPort,
) -> Result<AuthReport, crate::identity::CatalogError> {
    use std::io::IsTerminal as _;
    if !std::io::stdin().is_terminal() {
        return Err(crate::identity::CatalogError::ConsoleUnavailable);
    }
    Ok(run_with_prompt(directory, port, &mut |text| {
        rpassword::prompt_password(text)
            .map_err(|_| crate::identity::CatalogError::ConsoleUnavailable)
    }))
}
