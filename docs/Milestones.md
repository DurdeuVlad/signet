# Milestones

Owner: repository owner. Dates are intentionally unset. Each milestone is pending; documents do not prove an implementation exists.

1. **Foundation:** choose and test the smallest Rust workspace and dependencies. Evidence: reproducible build, meaningful tests, enforced code budget and reviewed interfaces. Risk: provider/library mismatch.
2. **Token signing and validation:** sign a disposable PDF using the selected token and independently validate integrity, chain and revocation where available. Evidence: recorded test environment and independent reader results. Risk: token mechanisms and revocation availability.
3. **Private identity and form filling:** enter synthetic values privately, map fields without returning secrets, and review an unsigned filled PDF. Evidence: [identity acceptance matrix](../rust-specs/15-identity.md); no isolation claim until host-specific attacks are tested. Risk: PDF active content and same-user access.
4. **Remaining capabilities and local MCP:** implement the relevant [subsystem contracts](../rust-specs/README.md) in small reviewable changes. Evidence: per-subsystem acceptance tests and real host approval checks. Risk: unsupported vendor formats or host guarantees.
5. **Release readiness:** verify installation, recovery, security boundaries and independent interoperability before any release decision. Evidence: documented end-to-end results and unresolved risks. No release date or public distribution is assumed.
