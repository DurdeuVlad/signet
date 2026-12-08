# 14 — Rust installation, updates and compatibility

Status: **installation and migration remain specified, not implemented**. A Rust CLI foundation and Windows release workflow are being introduced separately; they do not implement installation, signing or migration. Checklist [14](../checklists/14-installation.md); shared [contract](00-system-contract.md), [CLI](10-cli-audit.md), [token](08-certificates.md).

## Objective and compatibility

Provide a reproducible Windows x86-64 user-level installation of a tested Rust `pfa-sign` executable and documented rollback to the existing Python CLI. Preserve the current user's working global launcher and credential unless an explicit, reviewed migration changes them. Installing locally in the future must be explicitly authorized; publishing a package, creating releases, pushing commits or deploying is outside this specification's authorization.

Existing Python installation uses `%USERPROFILE%\.local\bin\pfa-sign.cmd` and `%LOCALAPPDATA%\pfa-sign\` with its own virtual environment; the legacy user credential target is described in [08](08-certificates.md). These locations are observed baseline, not permission to delete or overwrite them. Rust credential compatibility has not been proven. The Rust binary must not use a new version of `pfa-sign` to conceal a failed migration or claim a saved PIN is usable when it is not.

## Interfaces

| Type | Proposed interface | Behavior |
| --- | --- | --- |
| Skill | `pfa-sign help installation`; `skills/installation/SKILL.md` | Explain supported platform, prerequisites, exact targets, version check, upgrade, rollback, credential preservation and uninstall. |
| Eye | `pfa-sign install preview --version VERSION [--plan-out PLAN] [--json]` | Inspect current launcher, candidate binary/checksum, explicit target paths and conflicts; show installation, PATH, configuration and credential effects, network needs and rollback. No installs, downloads, credentials or PATH writes. |
| Execute | `pfa-sign install execute --plan PLAN [--json]` | Perform only the explicitly authorized plan after rechecking files, hashes, version and target; stage and verify before switching launcher. |
| MCP | Installation preview may be exposed; execute only if the host can convey specific user authorization. No remote publication or system-wide elevation by default. |

Proposed target is `%LOCALAPPDATA%\Signet\versions\<version>\` for immutable versioned binaries and a stable user-level launcher; choose final casing/launcher path during migration after checking Windows conflicts. The current `.local\bin` directory is already in the user's PATH; inspect rather than append a duplicate. The plan binds candidate SHA-256, source, platform, destination, prior launcher identity and content hash, dependency/runtime requirements, intended PATH changes, credential migration state, rollback location and expiry. No PIN, private key or personal certificate is in the plan.

## Rust/build and installation sequence

`Cargo.toml`/`Cargo.lock`/`rust-toolchain.toml` own reproducibility; `signet-cli` provides the executable entry point; a future `scripts/install-user.ps1` owns Windows launcher switching and `scripts/rollback-user.ps1` restores the previous verified launcher. Install logic must not be hidden in crypto adapters. Choose exact toolchain, crate versions and signing/distribution mechanisms only after source, license and platform tests; do not pretend a future `1.0.0` example is an existing release.

1. Build on a clean Windows x86-64 environment with locked dependencies and run unit/integration suites. Record compiler, target, dependency lock, source revision and binary SHA-256. Test real SafeNet behavior separately with a specifically authorized disposable PDF.
2. Preview observes the current launcher and version, dependencies, trust stores, writable user paths and any planned PATH/configuration changes. No download or execution of the candidate is permitted in offline preview. Mark unknown signature/revocation/provider support explicitly.
3. Authorized execution rechecks the plan and stages the verified candidate in a new version directory on the intended filesystem. Run non-secret `--version`, `--help`, JSON schema and synthetic fixture smoke tests against the staged binary; verify the launcher target and hashes before switching.
4. Switch only the planned user-level launcher using a tested atomic/recoverable mechanism; retain a verified backup and record previous/new identities. No automatic administrator elevation, driver installation, trust-store changes, token content changes, PIN reads or credential deletion.
5. Verify the actual `pfa-sign` resolution in a fresh user environment, version and output. If stage/switch/smoke fails, restore the previous launcher and report the exact outcome. If switching or rollback completion is uncertain, return `unknown`, keep both versions and provide manual recovery instructions.
6. Uninstall preview identifies only app-owned paths; do not remove user documents, ONRC drafts, scans, audits or credentials without distinct explicit authorization. A user can continue using the Python launcher until Rust parity and token/reader evidence meet the release criteria.

## Acceptance matrix

| ID | Case | Required observation |
| --- | --- | --- |
| I01 | Fresh install in isolated synthetic user profile | Global command resolves to staged tested version; `--version`, help and JSON work. |
| I02 | Upgrade legacy Python installation using synthetic paths | Existing command and credential preserved until a verified switch; rollback restores exact prior launcher. |
| I03 | Offline/missing dependency, invalid candidate hash/signature, write denial | Abort before switch; no credential/trust/token modifications. |
| I04 | Crash after staging or during launcher switch | Previous or new launcher is recoverable; uncertain state is reported, not silently declared success. |
| I05 | Unicode/space paths, pre-existing files, PATH already contains launcher | Correct quoting, no overwrite and no duplicate PATH entry. |
| I06 | Synthetic Windows credential migration test | Verify target/encoding compatibility without reading real saved PIN; incompatible state is an explicit user-operated migration. |
| I07 | Uninstall/rollback | Preserve user docs, credentials, provider artifacts and audit records by default. |
| I08 | Specifically authorized disposable live-token test and independent reader check | Document binary hash, token behavior and validation status; do not claim full trust if revocation remains unknown. |

## Risks and gates

Windows version coverage, package signing, compiler/toolchain pin, dependencies, renderer/native libraries, PKCS#11 ABI, Credential Manager encoding and filesystem publication behavior remain implementation evidence gates. A user-level PATH entry is not a security boundary; another same-user process can replace the launcher. No claims of macOS/Linux parity without separate device, keyring and binary tests. Sources: [Cargo workspaces](https://doc.rust-lang.org/cargo/reference/workspaces.html), [Cargo lockfile](https://doc.rust-lang.org/cargo/guide/cargo-toml-vs-cargo-lock.html), [Windows credential management](https://learn.microsoft.com/en-us/windows/win32/secauthn/credential-management).
