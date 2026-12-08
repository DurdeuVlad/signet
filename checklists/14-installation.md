# Installation, update and compatibility

**Goal:** A repeatable Windows user installation and update process provides the same tested CLI to users and agents.

**System:** Inspect the existing global installation, package a versioned release, then exercise installation and rollback. Shared constraints and states are in [README](README.md).

**Dependencies:** [CLI results](10-cli-audit.md) for stable commands; all implemented slices for release testing.

## Checklist

- [ ] **pending** — Package a versioned CLI with pinned or locked dependencies, documented user-level install, uninstall and rollback, and a single source of truth for the installed copy.
- [ ] **pending** — Ensure installation/update never collects, resets or prints the PIN, changes token content or silently replaces certificate trust stores; preserve credential semantics.
- [ ] **pending** — Test fresh install, upgrade, failed-upgrade rollback, Unicode paths, existing output, offline install and uninstall; document filesystem hard-link requirements.
- [ ] **pending** — Validate actual global `pfa-sign` resolution, installed/source version identity, all tests and independent signature interoperability before claiming release readiness.
- [ ] **pending** — Check supported Windows and Python versions; do not claim macOS/Linux parity without separate middleware and test evidence.

## Skill, eye and execute functions

These are proposed interfaces to implement, not commands available today. Apply the [shared function contract](00-function-contract.md). Each interface must be usable from a person's shell and by an AI using equivalent structured input/output.

- [ ] **pending — Skill:** Provide `pfa-sign help installation` and an agent-readable local `installation` skill/reference covering prerequisites, exact examples, schemas, safety, failures and the eye/execute workflow.
- [ ] **pending — Eye:** Provide `pfa-sign install preview --version VERSION`: show exact version, target paths, dependencies, PATH or configuration changes, credential effects, collisions, rollback and whether network access is needed. Produce readable text and equivalent versioned JSON; identify unknowns and disclose local/network effects.
- [ ] **pending — Execute:** Provide `pfa-sign install execute --plan PLAN`: install, upgrade, roll back or uninstall only the explicitly selected authorized operation and return verified installed version and recovery details. Bind consequential changes to the reviewed inputs and options; report actual results, not the preview.
- [ ] **pending — Prove all three:** Test the documented skill examples, human and agent interfaces, useful preview and execution, failure output, and absence of forbidden preview effects. Record exact commands, fixtures and results.

## Detailed implementation plan

**File boundaries and ownership:** `pyproject.toml` owns package/entry point; dependency lockfile owns exact releases; `scripts/install-user.ps1` and `scripts/rollback-user.ps1` own Windows user install; `tests/test_installation.py` covers isolated user directories. Shared contract types and schema belong to [the architecture plan](00-implementation-plan.md), not vendor adapters.

**Sequence and data flow:** Preview computes target version, paths, dependency changes and rollback including existing `%LOCALAPPDATA%\pfa-sign` and `.local\bin\pfa-sign.cmd`. Build a staged environment, run smoke/contract tests, and switch the launcher only after successful validation under explicitly authorized local installation. Preserve the existing credential target and current version for rollback.

**Human and AI example:** `pfa-sign install preview --version 1.0.0 --plan-out plan.json`; after authorization, `pfa-sign install execute --plan plan.json`; `pfa-sign --version` verifies actual global resolution. Version and commands are proposed examples, not current releases. CLI text and versioned JSON must carry the same facts; expose equivalent local skill instructions and, after slice 11 exists, an MCP mapping.

**Acceptance-to-test map:** Fresh install and upgrade → global command and package hashes match tested version; injected pip failure → prior launcher and credentials preserved; Unicode/space paths, collisions, offline packages and unsupported hard links → explicit failures; rollback restores prior version and status without reading a real PIN. Add automated tests where feasible; preserve redacted commands and result evidence in the change record.

**Risk and rollback:** Stage new versions side-by-side and retain the prior tested launcher/environment until verification. Never delete user documents or credentials during uninstall or rollback; surface manual cleanup separately.

**Unresolved evidence / required capabilities:** Dependency lock policy, package distribution channel, code-signing and acceptable update scope need evidence. Do not publish, push or deploy without explicit authorization.

## Evaluation and evidence

Record installation commands, file versions/hashes, tests, rollback results and interoperability evidence. Apply adversarial code review.

## Stop conditions and decisions

Stop installation/update on ambiguous existing state or failure that could destroy user data; do not push, publish or deploy without explicit authorization. [Python packaging guide](https://packaging.python.org/en/latest/guides/writing-pyproject-toml/).
