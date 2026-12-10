# Identity catalog v1

Status: **partially implemented**. `signet identity list` reads and validates the public catalog. `signet identity setup` privately creates and renames catalog entries. Vault storage, encrypted fields, token links and MCP access are not implemented.

## Location and contents

The production catalog path is `%LOCALAPPDATA%\Signet\identity-catalog.json`. Debug test builds may redirect the catalog directory with `SIGNET_TEST_CATALOG_DIR`; release builds ignore that variable. The catalog is intentionally plaintext because it contains only agent-visible metadata:

```json
{
  "schema_version": "signet.identity-catalog.v1",
  "identities": [
    { "id": "id:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "name": "Personal" }
  ]
}
```

The schema permits exactly `schema_version` and `identities`; each entry permits exactly `id` and `name`. Unknown fields, duplicate fields, wrong types, malformed JSON and files over 1 MiB or with over 256 entries are inconsistent and fail closed. The entry cap bounds the pairwise normalized duplicate validation cost and is an implementation limit of this slice. IDs are lowercase `id:` plus 32 hexadecimal characters. Display names are 1-80 Unicode scalar values, reject control characters, and conservatively reject Unicode bidirectional format characters U+061C, U+200E, U+200F, U+202A..U+202E and U+2066..U+2069. Names are not trimmed or rewritten.

Duplicate detection uses canonical Unicode caseless matching: canonical decomposition before and after full case folding, matching the Unicode canonical caseless form `NFD(toCasefold(NFD(x)))`. The implementation combines `unicode-normalization` with the `caseless` crate's full folding iterator (Unicode 16 tables) because that pipeline is explicit and small. ICU4X is more complete and current but too large for this line-budgeted slice; `focaccia` is current but exposes comparison rather than the required normalization pipeline. This means case mappings added after Unicode 16 are not known to the matcher and are an explicit limitation.

## Read behavior and output

`signet identity list [--json]` opens only `identity-catalog.json` through the existing read-only local path boundary. It does not create the catalog, open or unlock a vault, read attributes, enumerate tokens or expose PIN status. A missing catalog is reported as an empty catalog. Malformed, inconsistent, reparse-point redirected or otherwise inaccessible catalog data returns `catalog-unavailable`/`catalog-io-failure` without partial entries.

Successful list output contains only entry `id` and `name` fields inside `data.identities`; human mode emits one-based `identity.N.id` and `identity.N.name` lines. The warning `catalog-hints-not-authorization` is required context: entries are hints for selection, never authorization or proof that an identity still exists in an authoritative vault.

## Private setup interaction

`signet identity setup` accepts no identity name, ID or other hidden value as a command-line argument, environment variable, file input or programmatic clipboard input. It first requires standard input to be a terminal; noninteractive or redirected standard input fails before catalog mutation with `private-console-unavailable`. Production input then uses `rpassword` 7.5.5: it opens Windows `CONIN$`/`CONOUT$` directly, uses `ReadConsoleW` for UTF-16 input, sets the input console mode to `ENABLE_PROCESSED_INPUT` so echo and line input are disabled, and restores the prior mode on drop. Prompts therefore do not enter stdout, the JSON result stream, shell history, redirected stdin or the clipboard. Signet never reads or writes the clipboard; Windows console paste is indistinguishable to the application from operator typing, so paste prevention is not claimed.

The first prompt states that display names are visible to agents, warns the operator to stop when screen sharing or recording is active, and requires Enter before the menu. Menu choices and names are hidden even though names are not secret; this reduces shoulder-surfed or captured casual input and gives one consistent private-entry mechanism. The UI displays existing display names only for explicit rename selection. User-correctable invalid names, normalized duplicates, stale selections and busy catalogs are explained in the console without process failure; malformed catalogs, unavailable console input and uncertain publication fail closed through the shared result contract.

`rpassword` was chosen over a hand-written `ReadConsoleW` loop because it already implements console-mode restoration, Unicode surrogate handling, editing keys and cancellation behavior across Windows console variants. Its configurable test hooks are not used in production input. The cost is five small lockfile packages total (one direct and four transitive), including an older duplicate `windows-sys` 0.61.2; a direct console implementation remains a possible future dependency-reduction task. Repository tests use a scripted in-process seam for UI decisions and a noninteractive process test for redirection rejection. During verification, the production `rpassword` path was also exercised through a pywinpty/ConPTY harness against a synthetic catalog: two identities were created without echoing typed names, one was renamed to a Unicode replacement without echoing it, the opaque ID was preserved, and the final list contained only IDs and names. That host-specific harness is evidence for this change but is not a committed regression test.

## Mutation, locking and publication

Creation validates the name before touching disk, serializes the read-modify-write transaction, validates the complete replacement catalog, generates a 128-bit opaque ID with `BCryptGenRandom` using the system-preferred RNG, and publishes only after validation. Rename selects only by exact opaque ID, preserves that ID, applies the same normalized duplicate-name rule, and cannot target a missing identity. The implementation has no deletion operation and therefore no ID reuse path.

`identity-catalog.lock` is held with Windows share mode zero for the whole mutation. Readers open an existing lock exclusively before reading, so cooperating readers and mutations are serialized; a missing lock before first setup is equivalent to the empty catalog state. Contention is retried for about two seconds and then reported as `catalog-busy`. The lock is not a security boundary against a same-user adversary, and lock-path reparse points fail closed.

Publication writes `identity-catalog.tmp` in the catalog directory, flushes it with `sync_all`, then renames it over `identity-catalog.json` with `SetFileInformationByHandle(..., FileRenameInfoEx, ...)` using `FILE_RENAME_FLAG_REPLACE_IF_EXISTS | FILE_RENAME_FLAG_POSIX_SEMANTICS`. This is the strongest supported Windows primitive found for POSIX-like replacement semantics: Microsoft documents that existing handles keep the replaced file while subsequent opens of the target name open the renamed file. The same-directory temporary file keeps the rename on one volume. Microsoft does not document a general cross-filesystem transaction or power-loss guarantee, so unsupported filesystems fail closed and durability remains explicitly limited. The temporary file and lock are opened with `FILE_FLAG_OPEN_REPARSE_POINT` and rejected if they are reparse points or directories.

A failed write before publication leaves the prior catalog intact. Any failed rename is conservatively reported as `catalog-write-unknown` because the API does not prove which side of the publication boundary was reached. Because the temporary file is complete and flushed before publication, the application never intentionally publishes a partially serialized entry; readers validate the complete schema and fail closed on malformed JSON. However, filesystem power-loss durability is not independently proven here, a missing catalog after a crash is indistinguishable from a catalog that never existed, and there is no vault generation or repair protocol in this slice.

## Security limits

The catalog is not a security boundary. It is not encrypted because its intended contents are agent-visible, but a syntactically valid same-user forgery is indistinguishable until an encrypted authoritative vault exists. Malformed or internally inconsistent entries are rejected, but valid forged entries cannot be detected in this slice. No isolation from an unrestricted same-Windows-user process is claimed. The default `%LOCALAPPDATA%` location normally inherits the Windows user profile ACL; this implementation does not independently verify or harden that ACL. Publication creates the replacement from a new temporary file, so a custom ACL applied directly to an existing catalog file is not preserved; only the catalog directory ACL is inherited.

The strict path boundary blocks reparse points, device objects, offline/virtualized placeholders and UNC/device namespaces observed by the existing tests. It reduces accidental path confusion but does not stop a same-user adversary racing replacement of path components after validation. Cross-process locking, mutation and atomic publication are implemented only for the public catalog; all vault interactions remain deferred.
