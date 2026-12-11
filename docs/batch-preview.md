# Batch manifest preview

Status: implemented only as a non-executable preview of an explicit manifest. Batch execution, token use, signing, journaling, output publication, network access and MCP invocation are not implemented.

## Interface and input

`signet batch preview [--json] < MANIFEST` reads one UTF-8 JSON manifest from standard input. It does not accept a manifest path or `--plan-out` in this slice, and it writes no persistent artifact. This is intentionally narrower than the proposed `batch preview MANIFEST [--plan-out PLAN]` interface in `rust-specs/07-batch.md`; standard input follows the existing canonical-plan preview pattern and avoids adding path or artifact behavior before execution exists.

The input is limited to 131,072 bytes and 100 items. Schema version must be exactly `1.0`. Unknown, duplicate, missing or wrongly typed fields are rejected. Required top-level fields are `batch_id`, ordered `items`, `on_error` (`stop` or `continue`) and `schema_version`. Each item requires:

- `item_id` and `batch_id`: 1–64 lowercase ASCII letters, digits, `-` or `_`, starting with a letter;
- `operation`: currently only `pdf-sign`; this is an allowlist for schema review, not a claim that signing exists;
- `profile`: bounded machine text, reported as declared but not resolved or executed;
- `input_path` / `output_path`: bounded display UTF-8 text, at most 256 UTF-8 bytes;
- `input_sha256` and `certificate_sha256`: lowercase SHA-256 hexadecimal;
- optional `parameters`, using the canonical-plan name/value shape, sorted by unique name. Parameters are validated and bound into the canonical digest but are not echoed in the result.

Example, with synthetic hashes and paths replaced by the reviewer's actual declared paths:

```json
{"batch_id":"batch-1","items":[{"certificate_sha256":"0000000000000000000000000000000000000000000000000000000000000000","input_path":"C:\\synthetic\\a.pdf","input_sha256":"ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb","item_id":"item-1","operation":"pdf-sign","output_path":"C:\\synthetic\\a-signed.pdf","parameters":[],"profile":"default"}],"on_error":"stop","schema_version":"1.0"}
```

`parameters` may be omitted; canonical serialization represents omission as an empty array. Serde's typed field order is lexicographic for this ASCII key set, as in canonical plans. The result reports `manifest_sha256`, the SHA-256 of that canonical typed JSON serialization. It is tamper evidence for the reviewed text, not consent, authorization or protection against same-user substitution.

## Preview checks and side effects

Preview validates the complete manifest before touching declared files. It rejects empty or oversized manifests, duplicate item IDs, duplicate input identities, duplicate output identities and input/output aliasing. The comparison key is internal only: slash direction is treated equivalently and Unicode text is NFD-normalized and case-folded. The displayed paths remain the caller's exact strings; Signet does not rewrite or silently canonicalize them. This catches exact duplicates and obvious Windows casing/normalization collisions, but it is conservative and does not prove hard-link, short-name, filter-driver or object-manager identity.

Paths must use the existing Windows local-boundary shape: an absolute ASCII drive-letter path, no relative or drive-relative path, parent traversal, UNC, device/verbatim namespace, control or Win32-ambiguous component, trailing separator, empty component, or redundant `.` segment. Input files are opened through the writer-excluding local boundary and at most 64 MiB per declared input is read to calculate SHA-256. No other file contents are read. The calculated value must equal the declared `input_sha256`; mismatch fails the whole preview. Output parent chains are opened without creating anything and must be local, ordinary and non-reparse. An existing destination, reparse point or boundary-unsafe destination fails closed. These checks are a snapshot for review only and are not a durable reservation or execution-time collision proof.

A successful result enumerates only declared item IDs, input paths and hashes, operations, profiles, certificate fingerprints, output paths and per-item readiness. It intentionally omits parameter values and document contents. Paths are intentional review disclosures and pass the shared display-text redaction boundary. The result also reports exact item count, `on_error`, canonical manifest digest, `validation=manifest-schema-input-hashes-and-destinations`, `read_scope=declared-inputs-only`, `execution_authorization=none`, and false token/network/persistent-write flags.

## Design evidence and limitations

External dry-run designs informed the narrow interface but were not copied blindly. POSIX/GNU `make -n` can still execute `+`, recursive-make or include-remake lines, so echoing shell commands is not an adequate safety boundary for signing. Ninja uses a generated explicit build graph and disables jobserver integration in dry-run mode; the batch manifest similarly names explicit items rather than shell rules or glob expansion. `just --dry-run` prints what would run, but Signet returns structured review data rather than executable commands. rsync documents that `--dry-run --itemize-changes` should match the real run only barring external changes and system-call failures; this preview therefore labels readiness as a snapshot and requires future execution-time rechecks. Terraform separates plan inspection from apply and has machine-readable plan output, while warning that sensitive values can appear in plan data; Signet binds the whole manifest by digest but omits free-form parameter values from the result.

No independent caller-authorized root scope exists yet. The explicit manifest is the review artifact, and the local boundary permits ordinary absolute drive-letter paths after rejecting the unsafe namespaces listed above. A future execution design must define and enforce the caller-authorized scope required by `rust-specs/07-batch.md` before writing output. Preview success is not batch readiness in a changing filesystem, not signing readiness, not certificate/token availability, not trust evidence, not authorization and not evidence that any output can be created later.
