# PDF verify-integrity

Status: implemented for a narrow offline subset on Windows x86-64. This is byte-range and CMS **integrity** validation only. It is not certificate-chain validation, trust evaluation, revocation checking, authorization, modification analysis or a legal/ONRC validity determination, and it never claims to be.

## Operation

`signet pdf verify-integrity [--json] PATH` reads one bounded byte snapshot of a local PDF through the same writer-excluding read-only boundary, input limit and parser as `pdf-parse-check`. It performs no network access, no token access and no persistent writes; the input file is never modified.

For every filled signature field it reports separately:

- `integrity`: `valid`, `invalid` or `unsupported`
- `coverage`: `complete`, `partial` or `invalid`
- `certificate_path` and `revocation`: always `not_checked` in this slice
- `reasons`: machine tokens such as `byte-range-missing`, `byte-range-invalid`, `subfilter-unsupported`, `signature-or-digest-mismatch`, `cms-or-algorithm-unsupported`, `coverage-partial`

The document aggregate is `valid` only when every filled signature has valid integrity and complete coverage. Any invalid signature or invalid byte range makes the document `invalid` (exit 3). No filled signatures is `unsigned` (exit 3), never an alias for valid. Unsupported formats, partial coverage or an indeterminate field inventory make the document `indeterminate` (exit 4); unsupported signatures can never silently validate. Parse failures keep the `pdf-parse-check` mapping.

## Supported subset and validation rules

Only detached CMS subfilters `adbe.pkcs7.detached` and `ETSI.CAdES.detached` are evaluated, using Windows `CryptVerifyDetachedMessageSignature` (digest and signature verification only; no chain or revocation evaluation). Byte ranges must be exactly four ordered, non-overlapping, in-file numbers; the gap between the two signed ranges must be exactly one hexadecimal string whose decoded value equals the signature dictionary `/Contents` entry. The CMS object must be well-formed DER with only zero padding. Coverage is `complete` when the ranges start at byte 0 and end at end-of-file; otherwise `partial` (indeterminate, never valid), because incremental-update/modification analysis is not part of this slice.

## Explicit limitations

- Certificate trust, revocation, timestamps, signer identity assurance, authorization and legal validity are out of scope; `not_checked` fields and warnings state this on every result.
- Digest/signature algorithm agility is whatever the Windows CMS decoder accepts; weak or unusual algorithms are not separately classified in this slice.
- A CMS too corrupt to decode, a CMS using unsupported algorithms, and a well-formed CMS whose RSA signature value is corrupted all report `unsupported` (indeterminate) rather than `invalid`: crypt32 reports signature-value failure as `STATUS_INVALID_SIGNATURE` (`0xC000A000`), which this slice does not yet map into the invalid family. All of these fail closed (never valid, exit 4), but they are not distinguished further. Digest mismatch over the signed byte ranges is reported `invalid` with exit 3.
- The first CMS signer is verified; signer-count conformance is not evaluated (any signer signs the same content, so a verifying signer proves byte-range integrity).
- Later revisions and modification permission analysis are not implemented: `partial` coverage is always indeterminate rather than classified permitted/forbidden.
- Expired or otherwise time-invalid signer certificates may be rejected by the platform verifier as `unsupported` rather than reported as integrity-valid; trust-time evaluation is out of scope.
- Extraction uses the parsed signature dictionary plus raw gap bytes; it does not re-derive object offsets from the cross-reference table.

The test fixture is a synthetic self-signed RSA-2048/SHA-256 CMS produced offline with OpenSSL over a generated PDF; no real identity, certificate or private key exists in the repository. Validity dates inside the fixture certificate are synthetic.
