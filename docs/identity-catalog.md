# Identity catalog v1

Status: **partially implemented**. `signet identity list` reads and validates the public catalog. Private setup, creation, rename, vault storage, token links and MCP access are not implemented in this slice.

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

The schema permits exactly `schema_version` and `identities`; each entry permits exactly `id` and `name`. Unknown fields, duplicate fields, wrong types, malformed JSON and files over 1 MiB or with over 256 entries are inconsistent and fail closed. IDs are lowercase `id:` plus 32 hexadecimal characters. Display names are 1-80 Unicode scalar values, reject control characters, and conservatively reject Unicode bidirectional format characters U+061C, U+200E, U+200F, U+202A..U+202E and U+2066..U+2069. Names are not trimmed or rewritten.

Duplicate detection uses canonical Unicode caseless matching: canonical decomposition before and after full case folding, matching the Unicode canonical caseless form `NFD(toCasefold(NFD(x)))`. The implementation combines `unicode-normalization` with the `caseless` crate's full folding iterator (Unicode 16 tables) because that pipeline is explicit and small. ICU4X is more complete and current but too large for this line-budgeted slice; `focaccia` is current but exposes comparison rather than the required normalization pipeline. This means case mappings added after Unicode 16 are not known to the matcher and are an explicit limitation.

## Read behavior and output

`signet identity list [--json]` opens only `identity-catalog.json` through the existing read-only local path boundary. It does not create the catalog, open or unlock a vault, read attributes, enumerate tokens or expose PIN status. A missing catalog is reported as an empty catalog because setup is not yet implemented. Malformed, inconsistent, reparse-point redirected or otherwise inaccessible catalog data returns `catalog-unavailable`/`catalog-io-failure` without partial entries.

Successful list output contains only entry `id` and `name` fields inside `data.identities`; human mode emits one-based `identity.N.id` and `identity.N.name` lines. The warning `catalog-hints-not-authorization` is required context: entries are hints for selection, never authorization or proof that an identity still exists in an authoritative vault.

## Security limits

The catalog is not a security boundary. It is not encrypted because its intended contents are agent-visible, but a syntactically valid same-user forgery is indistinguishable until an encrypted authoritative vault exists. Malformed or internally inconsistent entries are rejected, but valid forged entries cannot be detected in this slice. No isolation from an unrestricted same-Windows-user process is claimed. The default `%LOCALAPPDATA%` location normally inherits the Windows user profile ACL; this implementation does not independently verify or harden that ACL.

The strict path boundary blocks reparse points, device objects, offline/virtualized placeholders and UNC/device namespaces observed by the existing tests. It reduces accidental path confusion but does not stop a same-user adversary racing replacement of path components after validation. Cross-process writer locking, mutation and atomic publication are deferred to the private-setup slice.
