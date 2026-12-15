# Countersignature design evidence (issue 04.06)

Research outcome for countersigning a selected CMS signer. Verdict:
**implementable on the Windows platform path** — the documented
multi-signer encode block does not apply, because countersigning is
not adding a second signer to the content.

## Why the multi-signer block is irrelevant here

RFC 5652 section 11.4: a countersignature is an unsigned attribute
carrying a complete SignerInfo whose input is the *signature value*
of the target signer — not the original content. The platform
rejection of `CMSG_CTRL_ADD_SIGNER` (documented in the 04.04 evidence)
governs adding parallel content signers; countersignature production
uses a separate, dedicated API surface.

## Platform API contract (verified against windows-sys 0.101)

All four entry points are linked from `crypt32.dll` and exposed by the
crate version already in the dependency tree:

- `CryptMsgCountersign(hCryptMsg, dwIndex, cCountersigners, rgCountersigners)` —
  countersigns the signer at `dwIndex` inside an open message handle.
  This is the implementation path: open the existing CMS with
  `CryptMsgOpenToDecode`, countersign the selected signer index, then
  re-retrieve the encoded message.
- `CryptMsgCountersignEncoded(...)` — standalone variant producing an
  encoded countersignature attribute from an encoded SignerInfo;
  requires manual attribute insertion, so it is the fallback only.
- `CryptMsgVerifyCountersignatureEncoded` / `...Ex` — platform
  verification of countersignatures against the signer-info signature
  bytes, enabling the acceptance proof with independent machinery.

`CMSG_SIGNER_ENCODE_INFO` is the same structure used for content
signing; the private key association comes from the executing user's
token/certificate selection per the existing authorization contract.

## Acceptance mapping

- "A countersignature validates against the selected signature value":
  proven with `CryptMsgVerifyCountersignatureEncoded` over the exact
  signature octets, cross-checked by extraction and re-verification.
- "Original signer remains valid": byte-level — the content and the
  target SignerInfo's signed attributes are untouched; only the
  unsigned-attribute SET grows. Verified by re-validating the original
  signature after countersigning.
- "Absent or ambiguous target is rejected": signer selection is by
  exact index or exact signer-certificate fingerprint; zero matches or
  multiple matches refuse distinctly before any cryptographic call.

## Open questions to resolve in implementation

1. Re-encoding round-trip: after `CryptMsgCountersign` on the decode
   handle, the updated CMS must be retrieved (encoded-message param).
   Whether DER input round-trips byte-exactly for the untouched
   portions is to be proven by fixture test — DER is canonical so it
   should; BER input is honestly out of scope for v1 with exact
   rejection if encountered.
2. Whether `CryptMsgCountersign` mutates the decode handle in place or
   requires an encode step — resolved by the first live fixture test.
3. The dependency on 04.04 (#31, in flight) means implementation
   chains on that lane's CMS creation machinery.

## Non-goals confirmed

No timestamping of countersignatures in this lane (slice 03 owns time);
no trust claims — a valid countersignature proves key possession over
the signature bytes, never approval of the content.
