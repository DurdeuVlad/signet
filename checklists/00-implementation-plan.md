# Implementation architecture and delivery plan

> Historical Python-oriented plan: the user selected Rust. Module paths in this document are superseded by the [Rust system contract](../rust-specs/00-system-contract.md); its functional requirements, safety principles and evidence requirements remain useful where consistent with that contract.

## Outcome and present state

Build the 14 slices in the [index](README.md) as a local Windows-first CLI that a person can use in PowerShell and an AI can drive with structured requests. Each slice needs a discoverable skill/reference, eye/preview and execute capability as defined in the [function contract](00-function-contract.md). A local MCP server is a later adapter, not a prerequisite for the CLI.

Currently `E:\Github2\pfa-docs\pfa_sign.py` owns argument parsing, credential access, SafeNet PKCS#11, PAdES signing and output writes in one module; `test_pfa_sign.py` covers some failure cases and a disposable software-key PDF. The separately installed `%LOCALAPPDATA%\pfa-sign\pfa_sign.py` was hash-equal when inspected, but is a separate copy. A real token produced an intact PDF; revocation-enabled validation failed, and independent PDF-reader trust remains unproven. Do not equate this evidence with full DigiSigner parity.

## Proposed ownership and dependency direction

The repository does not yet have a package convention. The following is a proposed smallest extensible structure, not an assertion about existing files. Create each module only when its first slice needs it; equivalent names are acceptable if the ownership and tests remain explicit.

| Proposed location | Semantic owner / public boundary | Allowed dependencies |
| --- | --- | --- |
| `pfa_sign/cli.py`, `pfa_sign/__main__.py` | Argument parsing, human/JSON presentation, exit codes; calls application operations | `contracts`, `operations`; never reaches directly into PKCS#11 or vault internals |
| `pfa_sign/contracts.py`, `pfa_sign/plans.py` | Versioned request/result and preview-plan semantics; no provider SDK types | Standard library; adapter types translated at their boundary |
| `pfa_sign/operations/` | Slice-specific inspect, plan and execute orchestration | `contracts`, `plans`, injected ports/adapters; never imports CLI or MCP |
| `pfa_sign/adapters/` | SafeNet/PKCS#11, Windows Credential Manager, PDF/CMS/XML libraries, filesystem, HTTP/TSA and viewer integrations | Vendor libraries; translate vendor errors into semantic outcomes |
| `pfa_sign/mcp_server.py` | MCP protocol mapping to the same application operations | `contracts`, `operations`, MCP SDK; no direct private-key or vault access |
| `skills/<area>/SKILL.md`, `docs/` | Human/agent guidance and source evidence | Calls documented public interfaces only |
| `tests/`, `tests/fixtures/` | Unit, contract and disposable integration fixtures | Public operations and test-only adapters; no real PINs, personal documents or private keys |
| `pyproject.toml`, lockfile, release/install scripts | Package metadata, reproducible environment, user install/rollback | Package public entry point; no private-token state |

The service owns domain meanings such as `valid`, `invalid`, `indeterminate`, certificate selection and plan freshness. CLI and MCP adapt those outcomes, not reimplement policy. PKCS#11 IDs, library exceptions and PDF object structures stay behind adapters. Avoid a general-purpose plugin framework or a new daemon until a concrete slice requires one.

## Shared proposed interface

All examples in the slice files are target contracts, not commands currently available. Preserve existing `pfa-sign auth`, `status`, `logout` and `sign INPUT OUTPUT --sha256 HASH` during migration until a tested compatibility replacement is documented. Never change the existing installed command merely by editing workspace code.

For new operations, use `pfa-sign help AREA`, `pfa-sign AREA preview ... --json`, and `pfa-sign AREA execute --plan PATH --json` where the operation changes state. A read-only validation run can use `verify run INPUT` and need not fabricate a plan or state change. Text output defaults to clear human language; JSON is versioned, machine-readable and contains the same facts, with diagnostics on stderr. MCP maps the same request/result model and must not expose arbitrary shell or PIN retrieval.

Initial result envelope, to be finalized by the CLI contract slice:

```json
{"schema_version":"1.0","operation":"pdf.verify","status":"indeterminate","data":{},"warnings":[{"code":"REVOCATION_UNKNOWN","message":"Revocation evidence unavailable"}],"error":null}
```

Proposed process exit codes: `0` completed and valid/successful; `2` usage or malformed input; `3` operation completed but signature invalid; `4` validation indeterminate; `5` authorization/token/credential unavailable; `6` operational failure or uncertain durable result. Batch partial outcomes require a documented nonzero code and item-level results. Settle the precise mapping once in `contracts.py`; never make clients infer success from human text.

## Preview, execution and confidentiality contract

For consequential operations, a preview describes exact source hashes, output paths, operation/parameters, public certificate fingerprint, relevant policy, network destinations, collisions, expiration and unknowns. A visual preview uses a local render and labels non-final appearance. Persist a plan or preview only at an explicit local destination; otherwise return it to the caller. A plan must contain no PIN or private key. Use a canonical, versioned representation to compute a digest and reject changes to any bound field before execution; re-read and hash input bytes and recheck token, output, policy and plan expiry. A digest is neither authorization nor a tamper-proof boundary against processes running as the same user. The host/user's authorization remains a separate requirement.

An eye call cannot sign, decrypt, submit, install, upload, spend money or mutate credentials. An explicitly requested preview image or plan is an allowed local artifact and must be identified; disclose any network read and offer an offline mode. For output writes, choose and test a platform-safe no-overwrite strategy; the existing hard-link approach can fail on cloud/network filesystems. Clean up only files created by the operation, and on uncertain write or signing outcome report `unknown` rather than retrying. No PIN in CLI arguments, environment variables, logs, JSON or chat; saved Windows credentials are readable by other processes under this user account.

### Proposed plan and execution lifecycle

The following illustrative structure is a design target; field names and canonicalization must be finalized and tested once, not implemented independently by each slice. Values are synthetic and the example is not an authorization or executable plan.

```json
{
  "schema_version": "1.0",
  "operation": "pdf.sign",
  "created_at": "2026-01-01T10:00:00Z",
  "expires_at": "2026-01-01T10:15:00Z",
  "input": {"path": "sample.pdf", "sha256": "<64 hex characters>"},
  "output": {"path": "sample-signed.pdf", "overwrite": false},
  "certificate": {"sha256_fingerprint": "<64 hex characters>"},
  "options": {"appearance": "invisible", "profile": "basic"},
  "network": {"allowed": false, "destinations": []},
  "status": "ready",
  "plan_digest": "<digest of canonical plan excluding this field>"
}
```

1. **Prepare:** validate paths, formats, selection and policy; snapshot/read the exact bytes; identify destination existence, certificate and external interactions. Produce `ready`, `blocked` or `indeterminate` with reasons. In offline preview no network calls occur.
2. **Review:** present the same material facts as accessible text and JSON, plus local visual output when meaningful. If the caller explicitly requests persistent plan or image files, identify their paths and privacy exposure; otherwise retain no persistent preview artifact.
3. **Authorize:** associate the user's existing explicit authorization with the exact operation and plan using host capabilities where available. Do not equate clicking preview, a digest, a saved PIN or an MCP annotation with consent. For read-only validation no signing authorization is required.
4. **Revalidate:** parse only a known schema version; enforce expiration using an injected UTC clock; recompute the canonical digest and exact input hash; verify the selected public certificate fingerprint, output collision, requested network and policy. Reject unknown critical fields or changed values before token use. A locally stored plan is still editable by the same Windows account; this mechanism detects ordinary drift, not an attacker controlling the process.
5. **Execute and publish:** use the validated input bytes, perform one requested operation, validate expected result where applicable, and publish via a tested no-overwrite method. Emit a receipt with plan digest, input/output hashes, certificate fingerprint, operation, status and warnings. Separate external verification from signature creation; never call a signature trusted merely because output exists.
6. **Recover:** track `not_started`, `started`, `succeeded`, `failed` and `unknown` when an operation can outlive a response or mutate external state. If token signing or publication may have completed but no durable receipt exists, reconcile before offering a retry. Clean up only identified operation-owned temporary files.

Acceptance for the common lifecycle: mutate each bound field and input after preview, expire the plan, race output creation, remove/replace the token, interrupt after token use and simulate failed publication. Each test must prove no unauthorized operation or overwrite, and return a non-success status when outcome is unknown. Tests must also cover valid pre-existing user authorization without adding a redundant approval prompt.

## Dependency order and delivery gates

1. Establish shared contracts and tests while preserving the existing CLI; build certificate discovery (08) and verification (01). Investigate the observed revocation failure before presenting full trust.
2. Build PDF appearance (02), review/preview (12), timestamp profiles (03) and structured CLI/audit (10). Their common schema and plan ownership must be implemented once, not separately per slice.
3. Implement CMS (04), XML (05) and encryption (06) independently after shared certificate/trust boundaries. Batch (07) delegates to only the completed operations and reports partial outcomes.
4. Add MCP (11) as an adapter to existing application contracts; add provider renewal (09), diagnostics/settings (13) and user installation/updates (14) in parallel where their dependencies permit. The listed numbers are identifiers, not a mandatory pipeline.

Each slice is independently complete only when its existing checklist, its detailed test map and the shared contract all pass. For every criterion record a test command or observable evidence, environment, result and unresolved gaps. Real token, independently configured reader, provider or ONRC behavior must be observed before making claims about that environment. Keep all work unsigned/unsubmitted and avoid uploads, purchases, deployments, destructive actions and remote changes unless specifically authorized.

## Risks, recovery and rollout

- **Revocation and provider trust:** reproduce the real OCSP/CRL failure; distinguish invalid from unavailable and do not silently downgrade. Reader, trust-list and provider outcomes can differ.
- **Credential scope:** retain direct local PIN entry for `auth`, one login attempt on failure, and explicit logout; warn that Credential Manager is scoped to the Windows user, not the agent. Do not run real PIN tests unattended or print secrets.
- **Preview drift and concurrency:** bind exact bytes and policy to a reviewed plan, recheck, and test mutation and output races. Secure approval against a hostile process under the same account is not established by hashes.
- **Migration and rollback:** keep the existing command and saved-credential target compatible; use isolated environments, pin dependencies and test upgrade/rollback with synthetic credentials before switching the installed launcher. A release must have a documented reversion path; installation or external deployment still requires appropriate user authorization.
- **Unresolved provider decisions:** TSA endpoint, entitlement, renewal API and precise XML/encryption formats require provider or fixture evidence; do not invent them. Decide ordinary implementation details from evidence and ask the user only for consequential choices.

Prior art: [pyHanko PAdES signing](https://docs.pyhanko.eu/en/stable/cli-guide/signing.html), [OpenSSL CMS](https://docs.openssl.org/master/man1/openssl-cms/), [MCP tools specification](https://modelcontextprotocol.io/specification/latest), and [Terraform plan](https://developer.hashicorp.com/terraform/cli/commands/plan). These sources inform the proposed boundaries; they do not prove compatibility with the user's token, DigiSign or ONRC.
