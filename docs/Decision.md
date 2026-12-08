# Decisions

## Keep code light — adopted by owner

For every pull request, the net diff from the merge base may add **at most 500 lines of code**, including tests, build files, scripts, workflow configuration, generated code and blank/comment lines in those files. Deletions do not offset additions. This is a ceiling, not a target: remove unnecessary code and dependencies, reuse proven libraries, prefer simple designs, and justify new code by the behavior and risk it addresses. Do not compress code or avoid meaningful tests to reduce line count.

Only `.md`, `.markdown`, `.rst` and `.txt` files within `docs/`, `rust-specs/` or `checklists/`, and root-level files with those extensions, are documentation exempt from the budget. Documentation should be concise and concrete. All other paths count as code, including data, configuration and documentation outside those locations. Renaming exempt documentation into a counted path counts the entire destination file. When GitHub omits a patch, the check conservatively counts the entire destination file. Binary additions or modifications in counted paths are rejected because a line budget cannot measure them. The check fails closed if it cannot obtain a complete diff. Otherwise line counts are GitHub's added-line counts, not deleted lines.

The automated check runs the default branch's code on pull requests targeting that branch, using read-only permissions; other target branches are not enforced. Branch protection must require it and restrict direct pushes to enforce the policy; repository owner/admin bypass and account plan restrictions can limit enforcement. Required-check compatibility with this event must be proven in a real pull request. The check cannot stop intentionally misleading extensions, splitting work across PRs, or an authorized maintainer changing the policy. Review the full diff and challenge needless code as well as the count. Policy changes require review like other changes; no automatic exception.

## Architecture — planned

Rust is the implementation target; the existing Python experiment is a reference, not a dependency. Use a local CLI first and a local MCP adapter over the same services. Use explicit skill, eye and execute interfaces. Compare existing maintained libraries before building cryptography, parsing or PDF tooling. [System contract](../rust-specs/00-system-contract.md).

## Identities and credentials — planned

An identity has an agent-visible name and private fields. Multiple profiles may share a token credential; a token can link to multiple identities. PINs are entered privately and never sent to the agent. Same-user DPAPI alone does not isolate an unrestricted local agent. Stronger isolation and safe approval need evidence before release. [Identity contract](../rust-specs/15-identity.md).

Open decisions: suitable Rust PDF/PKI libraries, Windows isolation and broker design, supported hosts, token interoperability, and any public release or license. Revisit architecture when tests expose incompatibility or a simpler approach meets the same security and behavior requirements.
