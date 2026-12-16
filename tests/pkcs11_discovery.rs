//! Synthetic evidence for PKCS#11 discovery trust boundaries: module
//! resolution enforces the documented trust policy — absolute dll paths
//! only, override violations rejected as untrusted rather than loaded.
//! Live-token behavior is evidenced separately and locally; nothing here
//! requires hardware.

#![cfg(windows)]

use signet::pkcs11_discovery::{DiscoveryError, MODULE_OVERRIDE_ENV, resolve_module_path};

/// Guard serializing environment mutation: parallel tests in this
/// process share the variable, so every test holds the lock for its
/// whole lifetime and the guard restores absence on drop.
struct EnvGuard {
    _held: std::sync::MutexGuard<'static, ()>,
}
fn env_lock() -> EnvGuard {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    EnvGuard {
        _held: LOCK.lock().expect("env lock poisoned"),
    }
}
impl Drop for EnvGuard {
    fn drop(&mut self) {
        unsafe {
            std::env::remove_var(MODULE_OVERRIDE_ENV);
        }
    }
}

/// The override trust policy: a relative path is rejected as untrusted,
/// never probed or loaded — loading a module executes vendor code
/// in-process, so a path is never accepted implicitly.
#[test]
fn relative_override_is_rejected_as_untrusted() {
    let _guard = env_lock();
    unsafe {
        std::env::set_var(MODULE_OVERRIDE_ENV, "relative/path.dll");
    }
    let outcome = resolve_module_path();
    assert!(
        matches!(outcome, Err(DiscoveryError::ModuleUntrusted)),
        "relative rejected: {outcome:?}"
    );
}

/// Non-dll override extensions are rejected — the module surface is
/// exactly dlls, nothing else.
#[test]
fn non_dll_override_is_rejected_as_untrusted() {
    let _guard = env_lock();
    unsafe {
        std::env::set_var(MODULE_OVERRIDE_ENV, r"C:\Windows\System32\notepad.exe");
    }
    let outcome = resolve_module_path();
    assert!(
        matches!(outcome, Err(DiscoveryError::ModuleUntrusted)),
        "non-dll rejected: {outcome:?}"
    );
}

/// A nonexistent absolute dll path is untrusted too — the trust policy
/// requires the module to exist, never a guess.
#[test]
fn nonexistent_override_is_rejected_as_untrusted() {
    let _guard = env_lock();
    unsafe {
        std::env::set_var(MODULE_OVERRIDE_ENV, r"C:\definitely\nonexistent\module.dll");
    }
    let outcome = resolve_module_path();
    assert!(
        matches!(outcome, Err(DiscoveryError::ModuleUntrusted)),
        "nonexistent rejected: {outcome:?}"
    );
}

/// Without an override, resolution either finds a well-known system
/// module or reports module-not-found honestly — both outcomes prove no
/// guessing happened.
#[test]
fn resolution_without_override_never_guesses() {
    let _guard = env_lock();
    match resolve_module_path() {
        Ok(path) => {
            assert!(path.is_absolute(), "well-known path absolute");
            assert!(path.is_file(), "well-known path exists");
        }
        Err(error) => {
            assert!(
                matches!(error, DiscoveryError::ModuleNotFound),
                "absence reported honestly"
            );
        }
    }
}
