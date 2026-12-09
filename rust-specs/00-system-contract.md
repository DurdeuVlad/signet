# Signet: Rust system contract

Status: **design, not implemented**. This document and the numbered specifications supersede Python-specific proposed file paths in `../checklists/00-implementation-plan.md`; the checklist acceptance criteria remain applicable. Existing Python code is a behavior reference, not a Rust dependency or proof that the Rust implementation works.

## Scope and trust boundary

Signet is a Windows-first local CLI and, after CLI contracts are stable, a local stdio MCP server. It covers the 14 original indexed slices and the additional [private identities and form filling](15-identity.md) design; it does not file ONRC applications or conduct certificate-provider transactions automatically. Current evidence: one disposable PDF was signed with the SafeNet eToken by the existing Python CLI; its cryptographic signature was intact, but revocation-enabled validation failed and a separate PDF reader has not established trust. The Rust CLI is a foundation only; Rust signing and Rust/eToken integration do not yet exist.

An adversarial PDF, XML, CMS, plan, MCP client, local path, network response, or certificate is untrusted. Do not equate a valid cryptographic signature with trusted identity, qualified status, a valid timestamp, document-wide coverage, or acceptance by ONRC. Trust and revocation outcomes are independent. Same-user processes can read a Windows Credential Manager generic credential; a plan digest and a CLI/MCP confirmation are not a security boundary against a compromised process running as the same user.

Identity references do not provide isolation against a same-user agent with arbitrary file or process access: private values and filled documents require an actual OS-enforced boundary to keep such an agent from reading them. The identity specification defines a redacted cooperating-agent mode and makes stronger isolation a separate, unverified release gate. Never claim that a reference, a redacted response, or a plan hash alone prevents exfiltration.

## Rust workspace and ownership

This target structure is a plan, not an instruction to create code during the specification task:

```text
Cargo.toml                         workspace manifest and shared dependency policy
crates/signet-core/src/            immutable domain types, plans, outcome taxonomy, application ports
crates/signet-crypto/src/          CMS, PDF signing/verification, XML and trust adapter implementations
crates/signet-platform/src/        Windows Credential Manager, SafeNet PKCS#11, local FS and networking adapters
crates/signet-cli/src/             clap commands, human and JSON rendering; no provider policy
crates/signet-mcp/src/             stdio MCP adapter; delegates to the same core services
skills/<area>/SKILL.md             human/AI operational knowledge, no executable code
tests/fixtures/                    synthetic and disposable public fixtures only
docs/                              protocol and interoperability documentation
```

Dependency direction is `cli,mcp -> core <- crypto,platform`; concrete adapters are composed at the executable boundary. `signet-core` must not import `clap`, MCP, Windows, PKCS#11 or a PDF SDK. Provider-specific IDs, OCSP wire errors and PDF object types are translated inside adapters. The core exposes `inspect`, `prepare`, `execute` and `verify` ports; actions that have no persistent effect need not invent a write. No new server, network listener, general plugin registry or credential-sharing service is assumed.

## Technology decisions and gates

- Rust stable, edition 2024, Windows x86-64 MSVC target. Pin the exact compiler toolchain and crate versions in the future `rust-toolchain.toml`/`Cargo.lock` at implementation time after testing; do not invent a tested minimum supported Rust version now. `clap` is the proposed CLI parser and `serde`/`serde_json` own JSON boundaries.
- SafeNet: candidate `cryptoki` 0.12.1, dynamically loading the existing 64-bit SafeNet module. Enumerate slots before selecting, do not persist a process-local slot or object handle, and serialize operations per token. This crate exposes sessions and `sign`; actual mechanism and token interoperability remain a mandatory test, not a claim. [cryptoki session API](https://docs.rs/cryptoki/latest/cryptoki/session/struct.Session.html).
- PDF/PAdES: evaluate `underskrift` as a candidate because it documents three-phase signing and an external `CryptoSigner`, PAdES profiles and verification. Its claimed features are not independent conformance evidence. Gate selection on license, maintenance, Windows build, PKCS#11 prehash/mechanism compatibility, incremental update handling, adversarial fixtures, OCSP/CRL and Adobe/DigiSign interop. [Project documentation](https://github.com/kushaldas/underskrift). `lopdf` exposes incremental updates but is not itself a complete trust validator. [lopdf](https://docs.rs/lopdf/latest/lopdf/struct.IncrementalDocument.html). Do not implement custom PKI or PDF signature cryptography as a shortcut.
- Credential backend: identity-linked Rust token PINs use the user-scoped encrypted identity vault and shared token credential records described in [identity](15-identity.md). The Python reference separately uses a Windows generic credential with service target `PFA-DigiSign-eToken` and username `token-pin`; its backend also recognizes a compound fallback. **Compatibility is a gate:** use only a disposable synthetic credential to establish target, UTF encoding, persistence and fallback behavior; never read, print, migrate or overwrite the user's real PIN during research. Retain Python auth as a separate user-controlled migration path until a specifically authorized, tested transition.
- CMS/XML/encryption, visual renderer, trusted-list policy and timestamp provider have separate explicit research gates in their subsystem files. Use maintained implementations behind ports; no claim that a candidate supports the required token, format or profile without a test.

## Cross-subsystem contracts

Every subsystem specifies three surfaces: `skill` is a local guide with examples and safeguards, `eye` is inspection/preview, and `execute` performs a requested operation. Human text and versioned JSON must express the same semantics. MCP is an adapter to the same service; untrusted tool descriptions and document text cannot grant authority.

An eye call is offline and read-only by default: it must not sign, decrypt, submit, install, upload, spend money, change credentials or persist files. A caller may explicitly request local plan/render artifacts, whose paths and cleanup must be reported. Network inspection requires a separate explicit opt-in and disclosure of host and data. For visual PDF work, show page, rotation, crop box, coordinates, signer-label rendering, input hash and an explicit `preview_not_signed` marker. No visual result may be represented as proof of cryptographic validity.

For a mutating/signing execute, a versioned plan binds the operation, source SHA-256, canonical input and output identities, parameters, public certificate fingerprint, trust/network policy, expiry and expected side effects. An unkeyed hash detects accidental drift but does not prevent same-user tampering or prove consent. Use a single deterministic serialization and publish test vectors before implementation; reject unknown schema versions and unknown security-critical fields. Execute checks authorization, plan integrity and expiry, reopens and hashes the exact bytes that will be used, rechecks token identity and output collision, and only then invokes the token. If source bytes are held in memory or a locked snapshot, the signer must consume those same bytes. Ambiguous token results or a crash after a signing call are `unknown`, not automatically retried.

All result envelopes have `schema_version`, `operation`, `status`, `data`, `warnings` and `error`; no sensitive data in errors. Define a shared outcome enum covering `success`, `invalid`, `indeterminate`, `blocked`, `unknown` and `failed`; individual verification dimensions additionally distinguish `not_checked`/`not_applicable`. Initial process exits: 0 successful operation/valid result, 2 invalid request, 3 blocked operation or invalid signature, 4 indeterminate trust, 5 authorization/token unavailable, 6 operational failure/unknown; batch partial failure gets its own documented nonzero code. This is a target compatibility contract and must be validated against each subsystem's semantics before freezing it.

## Initial resource limits

These are explicit design defaults for the first implementation, not observed current behavior. A configuration may lower a default or raise it up to, but never above, the listed hard ceiling. Raising a configured limit above its default requires an explicit preview warning and tests; the hard ceilings themselves are immutable in this release and require a separately reviewed future version to change. No command may silently raise a limit because parsing failed. The implementation must reject excess before allocating or processing where possible, and report `RESOURCE_LIMIT_EXCEEDED` with the limit category rather than exposing document contents.

| Resource | Default | Hard ceiling for first implementation |
| --- | ---: | ---: |
| Input PDF | 64 MiB | 256 MiB |
| XML input | 8 MiB | 32 MiB |
| CMS or arbitrary input | 64 MiB | 256 MiB |
| Aggregate decompressed PDF/XML data per request | 256 MiB | 512 MiB |
| XML element nesting | 128 | 256 |
| Batch manifest entries | 100 | 1,000 |
| Rendered preview dimensions | 16 megapixels | 32 megapixels |
| MCP request JSON | 1 MiB | 4 MiB |
| Network connect timeout | 5 seconds | 15 seconds |
| Total time per network request, including redirects | 15 seconds | 60 seconds |
| One OCSP/TSA response | 1 MiB | 4 MiB |
| One CRL response | 16 MiB | 64 MiB |
| Redirects per request | 2 | 4 |

Limits apply to decoded bytes as well as advertised content length; stream accounting must stop expansion bombs. A PDF may contain several signatures and revisions: limit parser recursion and object count using library-supported quotas, and block files for which the selected library cannot enforce the configured bound. Fix exact parser object limits only after measuring the selected library; this is an explicit pre-implementation gate, not permission to use an unbounded parser. Test each configured limit at exactly the threshold and one unit over, and use cancellation/isolation where a third-party library cannot guarantee CPU/memory bounds. Real network restrictions and offline defaults in each slice remain in force.

Never transmit or print a PIN, store it in a source file, pass it in arguments or environment variables, or export the private key. `auth` is user-operated through private local input, attempts login once, and stores only after successful verification. Do not claim memory zeroization is complete merely because one buffer is zeroized; document library, OS and crash-dump limitations. `logout` ends the Signet session without deleting its credential and may not clear middleware caches; PIN removal is a separately scoped private user action.

## Safety and authorization

The user explicitly authorizes creation of a **private** GitHub repository after specifications are reviewed. This does not authorize committing or pushing private local files; the standing instruction requires explicit authorization for commit/push. No ONRC form, identity scan, PIN, personal certificate, token ID, private key, Python virtual environment, or generated test PDF is to be copied into a remote repository by default. Never sign official documents, submit applications, upload files, buy services, deploy, publish or delete user data without explicit authorization. Disposable local tests must be explicit and narrowly scoped.

## Delivery order and evidence

1. Define shared contract and verification (01); certificate/token selection (08) follows so signer identity can be stable across all operations. Research alternatives within each slice and document exact selection or evidence gate.
2. PDF appearance (02), timestamps (03), CMS (04), XML (05), encryption (06), batch (07), renewal (09), CLI/audit (10), MCP (11), preview (12), diagnostics (13), installation (14): one specification at a time; each has inputs, outputs, state/side effects, exact tests, failure cases and unresolved provider facts.
3. Perform an independent read-only security/consistency audit over all specifications; reconcile conflicting contracts and check all cross-links before claiming the design is ready for implementation.
4. Create the private repository only after the specification audit; verify account, privacy and URL by reading back metadata. No push or commit without separate explicit authorization.

Applicable references: [DigiSigner ONE manual](https://digisign.ro/uploads/Manual-de-utilizare-DigiSigner-One-Q2-2015.pdf), [DigiSign current instructions](https://digisign.ro/suport/instructiuni/), [MCP specification](https://modelcontextprotocol.io/specification/latest), [RFC 5652 CMS](https://www.rfc-editor.org/rfc/rfc5652), [RFC 3161 timestamp](https://www.rfc-editor.org/rfc/rfc3161), [RFC 5280 PKIX](https://www.rfc-editor.org/rfc/rfc5280), [RFC 6960 OCSP](https://www.rfc-editor.org/rfc/rfc6960).
