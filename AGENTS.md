# Signet working rules

- Read [the project decisions](docs/Decision.md) and the applicable [subsystem specification](rust-specs/README.md) before changing behavior.
- Minimize code and dependencies without obscuring behavior or cutting necessary validation. Explain why new code is needed and what simpler approach was considered.
- A PR must add no more than 500 counted lines as defined in the decision document. Docs are exempt only at the specified paths and extensions. Run the budget check; do not bypass or weaken it.
- Keep documentation lean, factual and specific. Mark untested claims and unresolved interoperability as such.
- Never include actual identity details, PINs, certificates, personal forms or private keys in the repository or fixtures. Use synthetic data.
- Never conflate a preview, visual stamp, cryptographic integrity, trust, legal authority or filing acceptance. Keep authorization and private data boundaries explicit.
- Before claiming a code change is merge-ready, perform an adversarial review and appropriate tests; an independent read-only auditor reviews meaningful or high-risk changes when available.
- Do not commit, push, publish, deploy, submit or take destructive action without the owner's authorization.
- For each release, write a specific, human-readable `CHANGELOG.md` section under `## [MAJOR.MINOR.PATCH]`, update the Cargo version and lockfile, and explain user-visible changes and limitations. Merge through the required checks before tagging that main commit `vMAJOR.MINOR.PATCH`. Never invent changes or release a tag with missing notes.
