---
name: installation
description: Install, upgrade or remove signet on Windows — currently source-build only with no installer. Use when installing signet, checking version compatibility, planning rollback, or assessing coexistence with the legacy Python pfa-sign setup.
---

# Installing signet — current reality

**No installer, package or release channel exists.** The only supported
installation is a source build. Anything claiming an MSI, package-manager
entry or one-command installer for signet is wrong — do not script against
imagined commands.

## Install (the whole procedure)

```
git clone <repository-url>
cd signet
cargo build --release
```

Produces `targetelease\signet.exe` — a self-contained Windows x86-64
binary. Copy it anywhere convenient; it needs no installation step,
no registry entries, no service, no runtime beyond the OS. Requires a
current stable Rust toolchain (rustup) at build time only.

## Verify

```
signet.exe --help
signet.exe doctor preview        # environment attestation surface
```

A successful `--help` listing operations is the complete installation
verification. The doctor preview attests what the binary can observe
about the environment.

## Upgrade

Replace the binary with a newer build. There is no user-state migration
because signet keeps no user state of its own — audit configuration, when
used, is an explicit file at a user-chosen path and survives binary
replacement untouched.

## Rollback and uninstall

Delete the binary. That is the complete uninstall — nothing else exists.
Rollback means keeping the previous binary before replacing it; since
no system state changes, rollback cannot fail.

## Coexistence with the legacy Python pfa-sign

The Python installation owns `%USERPROFILE%\.localin\pfa-sign.cmd`
and `%LOCALAPPDATA%\pfa-sign\`. signet never touches either, and is
deliberately named `signet` rather than `pfa-sign` so no launcher
collision or concealed migration can occur. Credentials in Windows
Credential Manager belonging to the Python tooling are never read,
written or deleted by signet.

## Failure shapes and recovery

- **Build fails** — toolchain problem, not installation damage: nothing
  was installed, nothing to clean. Fix the toolchain and rebuild.
- **Binary won't start** — architecture mismatch or corrupt copy:
  re-copy or rebuild. No repair step exists because no installation
  state exists.
- **Behavioral problems** — diagnose with `doctor preview`; report
  redaction-safe output per the diagnostics guidance.

## Limits

This skill documents the source-build reality. When real installation
machinery lands, this document must be rewritten against executed
installer evidence — the same standard as every other lane.
