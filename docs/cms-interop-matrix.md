# CMS/P7S interoperability matrix

Slice 04.07. Every cell records executable evidence or honest unknown —
never assumption. Independent means openssl; vendor means DigiSigner
ONE fixtures, which do not exist in this project.

## Independent cross-tests — PROVEN LIVE (evidence in queued lanes)

| Direction | Evidence artifact | Status |
| --- | --- | --- |
| Windows-signed detached CMS → openssl verify | tests in the cms_sign lane: both detached and encapsulated forms verify byte-exact through independent openssl | PROVEN |
| openssl-signed CMS → Windows verify | CMS verification lane: openssl-generated fixtures verify per-signer on Windows including mixed-trust divergence | PROVEN |
| Encapsulated extraction byte-exactness | extraction lane: all 256 byte values round-trip; openssl `-binary` extraction matches | PROVEN |
| Multi-signer verification | OpenSSL-generated 2-signer fixtures verify per-signer with diverging trust (Windows encoder CANNOT multi-sign — platform finding documented) | PROVEN-decode / PLATFORM-BLOCKED-encode |

## Platform capability findings — documented exactly

- **Windows CryptMsgOpenToEncode cannot produce multi-signer CMS on
  this platform**: array-at-open crashes the process;
  CMSG_CTRL_ADD_SIGNER rejects in all orderings. Multi-signer CREATION
  evidence uses openssl-generated fixtures — the spec-endorsed honest
  path — while verification handles them fully.
- Retrieval must use CMSG_CONTENT_PARAM; CMSG_ENCODED_MESSAGE is
  decode-side and fails with 0x80093004.

## Vendor interoperability — HONESTLY UNKNOWN

| Question | Status |
| --- | --- |
| DigiSigner ONE CMS flavor and attribute profile | UNKNOWN — no disposable vendor fixtures exist in the project |
| Vendor-specific signer requirements | UNKNOWN — same gate |
| Vendor acceptance of signet-produced signatures | UNKNOWN — requires vendor-side validation access |

**Closure condition**: obtain disposable vendor fixtures; analyze
actual structure cell by cell; extend this matrix. Any vendor-compat
claim before then is fabrication.

## Regeneration

The cited evidence lanes carry executable tests; once merged, rerun
`cargo test` across the cms suites. This matrix must be updated cell
by cell as vendor evidence appears.
