# PDF parse-check boundary

Status: implemented as a narrow offline structural parse-check. This is not PDF validation, signature verification, trust evaluation, rendering, redaction analysis or legal-acceptance evidence.

## Command and success meaning

`signet pdf parse-check [--json] PATH` opens a local file through the same writer-excluding Windows boundary used by `file-hash`, reads at most 64 MiB into memory, and attempts to parse it as an unencrypted, strictly readable PDF. Success means only that the exact bounded bytes were accepted by the configured parser subset and resource checks. It does not mean the document is well-formed in every PDF/SIGNificant detail, safe, trusted, signed, visually correct or suitable for filing.

The supported input subset is deliberately conservative: the `%PDF-1.0` through `%PDF-1.7` or `%PDF-2.0` header must start at byte zero, and the file must end with `%%EOF` followed only by ASCII whitespace. PDFs using leading padding, trailing incremental-update artifacts, zero pages or structures outside parser support receive `pdf-unsupported` or `pdf-malformed` rather than being silently called parseable.

## Fixed resource limits

| Limit | Enforced value |
| --- | ---: |
| Input bytes | 64 MiB |
| Aggregate decoded ordinary and object-stream bytes per request | 64 MiB |
| Direct array/dictionary nesting depth | 64 (deeper rejected) |
| Indirect objects after parse | 1,024 |

The input size is checked before allocation and again through the bounded read path. Stream payload bytes are opaque PDF data: bracket or `/Encrypt` text inside an ordinary stream does not affect either nesting or encryption classification.

`lopdf` does not expose an aggregate decoded-byte quota across separate streams. The command therefore performs two strict in-memory loads. The first load uses an object filter that drops object streams before they can inflate, only to establish strict xref/encryption state safely. If the file is unencrypted, a second strict load uses the filter to decode each object stream with the remaining aggregate budget, account its plaintext length, and replace that stream in memory with its already decoded bytes so `lopdf`'s normal object-stream load does not inflate it again. Ordinary non-object streams are then decoded once with the remaining budget. This is structural checking only; decoded bytes are discarded and never emitted.

This accounting depends on `default-features = false`, which keeps `rayon` disabled so object filtering is sequential on the calling thread. Enabling `lopdf/rayon` in a future dependency change would invalidate the thread-local accounting and must not be done without replacing that mechanism.

Object nesting is measured by traversing parsed `lopdf::Object` values after loading. Arrays and dictionaries contribute one nesting level; stream dictionaries are included; indirect references are scalar references and are not expanded. This catches direct nesting deeper than 64 even though `lopdf`'s own parser recursion defense is looser. Cyclic references cannot make this finite direct-object traversal recurse because references are not followed. The object quota is enforced after loading, but input bytes and the aggregate object-stream decode budget bound the pre-quota work.

## Strictness, encryption and unsupported structures

Loading uses `lopdf::LoadOptions` with `strict = true`, `force_reconstruct = false`, `password = None`, and `max_decompressed_size = Some(64 MiB)`. Strict loading rejects damaged xref offsets rather than repairing them. As defense in depth, any document whose `xref_recovery` is `Some` is rejected as `pdf-malformed` even if strict behavior changes in a future parser version.

Encryption is fail-closed and is not detected by searching arbitrary file bytes. After the first strict structural load, the command rejects before caller-controlled object traversal or stream decoding if any of these is true: `Document::was_encrypted()`, `Document::is_encrypted()`, or the trailer contains `/Encrypt`. This rejects empty-password encrypted PDFs even when `lopdf` can transparently decrypt them, as well as user-password encrypted PDFs that remain encrypted. No password UI exists, no password is accepted, and no document content is emitted.

Every non-object stream is decoded within the remaining aggregate budget. Unknown filters, invalid filter types, decode failures and unsupported image/filter behavior produce typed nonzero failure. Xref streams are decoded internally by `lopdf` during loading; each such stream is bounded by `max_decompressed_size`, but they are not part of the documented ordinary/object-stream aggregate total.

## Parser choice and residual risks

The selected parser is `lopdf 0.47.0` with `default-features = false`. The crate is MIT-licensed, maintained, and was published on 2026-11-04. Version 0.48 was deliberately not selected because it was only six days old at evaluation time. `lopdf` adds substantially more transitive lockfile packages than `vigia-hayro-syntax`; that cost is accepted because the correctness requirements need maintained strict xref behavior, encryption-state reporting, bounded stream decoding and object parsing rather than an obscure security-patch fork.

Residual limitations:

- The two-pass object-stream design costs up to twice the initial strict parse work. There is no independent CPU wall-clock limit.
- The object quota is post-load rather than a native pre-parse quota. Input size and the object-stream accounting bound this work, but a parser-native object quota would be preferable.
- The object-stream aggregate mechanism is a local integration around `lopdf`'s filter hook, not an upstream-supported aggregate quota API. It is correct only while `lopdf` is built without `rayon` and its filter invocation order remains as in 0.47.0.
- `lopdf` is a general PDF editing/parser library, not a strict PDF validator. Some spec violations or unsupported structures can still be accepted or mapped conservatively to `pdf-unsupported`/`pdf-malformed`.
