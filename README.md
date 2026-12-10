# Signet

Signet is a planned Windows-first Rust toolkit for local hardware-token document signing, verification and private form filling. People and AI agents should be able to inspect, preview and execute the same operations without handing the agent a PIN or identity values.

**Status:** CLI foundation only. Signing and identity functionality are not implemented; identity isolation, provider compatibility and independent PDF validation remain unverified. The earlier Python experiment is not included in this repository.

Run `signet --help` or `signet --version`. Windows x86-64 release ZIPs and SHA-256 checksums are published on the repository's Releases page. A versioned changelog entry and a matching `vMAJOR.MINOR.PATCH` tag on `main` are required for each release.

Only trusted maintainers may push release tags: an ancestry check in a tag's own workflow cannot defend against a malicious tag author changing that workflow. Releases are initially created as drafts; if a run fails after creating one, inspect the draft and its assets before manually completing it. A retry will not overwrite an existing draft or published release. The release executable is not yet code-signed.

- [Purpose and boundaries](docs/Business.md)
- [Decisions and code budget](docs/Decision.md)
- [Milestones](docs/Milestones.md)
- [CLI results and exit codes](docs/cli-results.md)
- [MCP stdio discovery](docs/mcp-discovery.md)
- [Rust specifications](rust-specs/README.md) and [original checklists](checklists/README.md)
- [Contributor and agent instructions](AGENTS.md)
