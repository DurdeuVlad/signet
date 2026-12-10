# PDF inspect boundary

Status: implemented as a narrow offline structural inspection. This is not PDF validation, signature verification, certificate validation, trust evaluation, rendering, redaction analysis or legal-acceptance evidence.

## Command and success meaning

`signet pdf inspect [--json] PATH` opens a local file through the same writer-excluding Windows boundary used by `file-hash` and `pdf-parse-check`, reads at most 64 MiB into memory once, hashes those exact bytes with SHA-256, and applies the same bounded structural parser as `pdf-parse-check`. No output file, PDF rewrite, network request, token lookup, password prompt or private-key operation is performed.

For a parseable input, `pdf_state=parseable` and `signature_state` is one of:

- `unsigned`: no syntactic signature fields were established;
- `empty-signature-fields`: at least one signature field was established and none has a `/V` value;
- `filled-signature-fields`: at least one signature field has a `/V` value that resolves to a dictionary;
- `indeterminate`: the inventory or a field value is structurally inconsistent, unsupported by this narrow traversal, cyclic, dangling or otherwise not safely established.

`filled` means only that `/V` is present and resolves to a dictionary. It does not mean that the dictionary has all required signature entries, that the bytes in `/ByteRange` were checked, that `/Contents` is a valid signature, that a certificate chain is valid, or that a document is legally accepted.

## Reported field metadata

The inspector starts at catalog `/AcroForm` `/Fields`, follows indirect field `/Kids` with inherited `/FT` and `/T` values, recognizes merged widget/field dictionaries and pure widget children, and protects traversal with the parser depth/object bounds plus cycle detection. Terminal effective `/FT /Sig` fields are reported with:

- `name`: the qualified `/T` path when present;
- `filled`: `true` when `/V` resolves to a dictionary, otherwise `false`;
- `byte_range`: the numeric `/ByteRange` array exactly as structural metadata, without coverage validation; arrays over 64 numbers or with invalid shape make the whole inventory indeterminate;
- `subfilter`: the signature `/SubFilter` name when safely representable;
- `signing_time`: the unauthenticated `/M` PDF text string when present.

PDF text strings are decoded with `lopdf`'s text-string decoder. If a field type, name, kid, signature value or metadata entry cannot be safely resolved or decoded, the inventory fails closed as `indeterminate` and partial field rows are not emitted. A qualified field-name path approaching the 512-character display boundary is likewise treated as indeterminate rather than amplified through recursive copies. Human output emits the signature-field array as compact JSON under the single `signature_fields=` key so it remains one line; JSON output carries the same array in `data.signature_fields`. At rendering, names, subfilters and signing-time strings are capped at 512 display characters and control, line/paragraph-separator or bidirectional-control characters are replaced wholesale with `[redacted]`; malformed digests and machine tokens are redacted by the shared output boundary. Field output is capped at the parser's 1,024 indirect-object bound. A parse failure uses `signature_state=not-established` and `signature_fields=null`, while retaining the already computed SHA-256 and byte length when the bounded input was readable.

## Conservative limitations

Malformed and encrypted inputs are typed failures (`pdf-malformed` or `pdf-encrypted-unsupported`); parser resource failures retain their existing `pdf-parser-limit-exceeded` or `pdf-decompressed-limit-exceeded` reason. External path denial never claims `unsigned`. Objects outside the reachable catalog `/AcroForm` field tree, including disconnected field-shaped objects and catalog `/Perms` signature dictionaries, are not enumerated as signature fields; their absence from this inventory is not a cryptographic unsigned/forged/valid verdict.

The inspector does not validate byte-range coverage, cryptographic contents, certificates, revocation, timestamps, document modification history or visual appearance. It does not execute JavaScript or PDF instructions. Incrementally signed real-world files, object-stream-hosted fields and uncommon malformed field/annotation shapes need broader interoperability evidence before stronger claims are made. Rendering output is bounded, but PDF text decoding still has no independent CPU wall-clock limit; oversized or repeatedly referenced text objects can make the inventory indeterminate or cost additional local processing before that output boundary is reached.
