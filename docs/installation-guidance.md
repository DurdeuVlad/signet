# Installation and recovery guidance — current reality

Slice 14.06. This document describes what installation actually means
for signet TODAY, verified against the repository state — not the
specified future installer. Honest first: **no installer, package,
release or migration machinery exists yet.** The specification in
rust-specs/14-installation.md is exactly that — a specification, its
own status line says "specified, not implemented".

## How to run signet today

The only supported path is building from source:

```
git clone <repository-url>
cd signet
cargo build --release
targetelease\signet.exe --help
```

Requirements: Windows x86-64, a current stable Rust toolchain
(rustup), no other dependencies. The binary is self-contained — it can
be copied anywhere and run directly. There is no installer to roll back
because nothing is installed: deleting the copied binary is the complete
uninstall.

## Coexistence with the existing Python setup

The observed baseline: `%USERPROFILE%\.localin\pfa-sign.cmd` and
`%LOCALAPPDATA%\pfa-sign\` belong to the legacy Python installation.
**signet does not touch either location** — no install step exists that
could. The Rust binary is invoked as `signet`, not `pfa-sign`, precisely
so no launcher collision or concealed migration can occur. If a future
migration is implemented it must be explicit and reviewed; nothing in
the current state migrates anything.

## Credentials

No credential migration exists or is claimed. Windows Credential Manager
entries belonging to the Python tooling are untouched — signet never
reads, writes or deletes them. Any credential-bearing future feature
must prove compatibility explicitly rather than assume it.

## Recovery

There is nothing to recover from: no system state changes. If a build
misbehaves, delete the binary. Source builds are reproducible from the
pinned dependency lockfile (`Cargo.lock` is committed).

## What changes when installation lands

This document must be rewritten with executed evidence: the real
installer commands, upgrade paths tested against synthetic environments,
rollback proof preserving credential targets and user files, and the
exact authorization surface. The standard is the same as every other
lane — behavior documented is behavior executed.
