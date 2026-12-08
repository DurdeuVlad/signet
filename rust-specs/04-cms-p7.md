# 04 — CMS/PKCS#7 P7M and P7S

Status: **specified; format and hardware interoperability pending**. Checklist [04](../checklists/04-cms-p7.md); shared [system contract](00-system-contract.md), verification [01](01-pdf-verification.md), timestamp [03](03-timestamps.md).

## Objective and terminology

Sign arbitrary local bytes in CMS SignedData using the SafeNet token; inspect, independently verify and safely extract existing CMS content. Support encapsulated and detached content, multiple independent signers and countersignatures only after their exact ASN.1 semantics are independently tested. `.p7m` and `.p7s` are conventional names, not reliable indicators of attached/detached structure. Read `ContentInfo` and SignedData fields; mismatched extensions yield a warning, not a guessed parsing mode.

CMS/PKCS#7 encoding and CAdES profile conformance are different claims. Default signing algorithm is SHA-256 with the certificate-compatible token mechanism; do not silently enable SHA-1 or downgrade algorithms. Timestamp and long-term claims require [03](03-timestamps.md). Input/output may be binary; never normalize line endings or interpret content as text.

## Skill, eye and execute

| Type | Proposed interface | Behavior |
| --- | --- | --- |
| Skill | `pfa-sign help cms`; `skills/cms/SKILL.md` | Explain format, detached content, co-sign vs countersign, trust/status and exact safe examples. |
| Eye | `pfa-sign cms preview INPUT --operation OP [--content PATH] [--output OUTPUT] [--plan-out PLAN] [--json]` | Offline by default. Display input/content SHA-256, parsed content type, existing signer fingerprints, proposed mode, output, token identity, unsupported structures and required side effects. No signing, extraction, network or credential read. A ready plan for a write operation requires an output; read-only verification does not. Persist the plan only with `--plan-out`. |
| Execute | `pfa-sign cms execute --plan PLAN [--json]` | Dispatch only `sign`, `verify`, `extract`, `cosign`, or `countersign` recorded in the plan. Recheck exact content bytes, target signer if relevant, output collision, certificate and policy. Verification is read-only and can also have a direct `cms verify` alias. |
| MCP | `cms_preview`, `cms_execute` | Same typed request and envelope; no raw credential access. |

For `sign`, plan requires `mode=encapsulated|detached`, `content_sha256`, requested output and public certificate fingerprint. For detached `verify`, caller must provide the exact original content and its hash. For `cosign`, bind original CMS bytes and content hash; for `countersign`, additionally bind the stable digest of the target signer's encoded SignerInfo/signature value, not just its ordinal. For `extract`, only encapsulated content can be written; request an output path explicitly and reject traversal, symlink redirection and pre-existing targets. Output identifiers and network policy are included in the shared plan contract.

## Ownership and execution

`signet-core::cms` owns mode, target-signer selection and per-signer outcome policy. `signet-crypto::cms` wraps a maintained ASN.1/CMS implementation and a certificate validator port; `signet-platform::pkcs11` owns session, mechanisms and signing. The CLI and MCP adapt the same service. `openssl cms` documents sign, verify, encrypt and decrypt and is an independent interoperability reference; its ability to access this specific Windows token/provider must be tested separately. [OpenSSL CMS](https://docs.openssl.org/master/man1/openssl-cms/).

1. Parse bounded DER and, only if explicitly supported, PEM/SMIME. Reject malformed or duplicate security-critical attributes and unsupported algorithms; report unknown constructs rather than dropping signers.
2. Resolve and hash the exact content bytes. Inspect all existing signer identifiers and signatures before constructing a plan. Eye never calls a signing session or writes extracted content.
3. Execute revalidates plan and authorization. Construct CMS signed attributes with correct DER encoding and content digest; sign using one verified PKCS#11 mechanism. Avoid accidental double hashing by testing the selected mechanism's expected input.
4. For co-sign, append a new SignerInfo with the same content binding while retaining original signer infos. For countersign, use a standards-compliant unsigned countersignature attribute bound to the selected signature bytes. If the chosen library cannot preserve or validate existing constructs, return `UNSUPPORTED_STRUCTURE` without changing the source.
5. Verify signature/digest for every signer and countersigner, path, revocation and any timestamp independently. Reuse shared trust policy; classify unsupported or unknown as indeterminate. An independently valid signer does not make another signer's invalid signature valid.
6. Publish only validated operation output to a new destination; include content/output SHA-256, operation, signer fingerprints and per-signer outcome in the receipt. Report unknown after uncertain token or write outcome; no automatic retry.

## Testable acceptance

| ID | Fixture / action | Required observation |
| --- | --- | --- |
| C01 | Binary bytes signed as encapsulated P7M and attached/detached P7S | Byte-for-byte extracted or matched content; independent OpenSSL verification. |
| C02 | Wrong or modified detached content | Digest mismatch, invalid result, no extraction or write. |
| C03 | Existing signed CMS co-signed | Both independent signatures remain valid and reference original bytes. |
| C04 | Countersignature against a selected signer | Countersignature validates against the selected signature value; original signer unchanged. |
| C05 | Multiple signers, mixed invalid/untrusted/unknown revocation | Each status preserved, aggregate conservative, no unchecked signer skipped. |
| C06 | Malformed ASN.1, duplicate attributes, unsupported algorithm, malformed PEM or extension mismatch | Typed failure/indeterminate; extension never determines semantics by itself. |
| C07 | Extract traversal path, existing target, plan/input changed, interrupted write | No overwrite or unauthorized filesystem escape; report uncertain state rather than retry. |
| C08 | Disposable DigiSigner and independent OpenSSL fixtures, including token signed output | Verify both directions; capture formats and flags. No private documents or keys in fixtures. |

## Gates and rollback

Inspect actual DigiSigner-created P7M, attached/detached P7S, co-sign and countersign fixtures before asserting exact interoperability. Select a Rust CMS implementation only after license, maintenance, Windows, external token signing, ASN.1 preservation and verification tests pass. No provider compliance or qualified signature claim follows merely from a valid CMS value. Rollback disables new code while leaving source and signed outputs intact; no operation may delete an existing file or credential.

Sources: [RFC 5652 CMS](https://www.rfc-editor.org/rfc/rfc5652), [OpenSSL CMS](https://docs.openssl.org/master/man1/openssl-cms/), [DigiSigner ONE manual](https://digisign.ro/uploads/Manual-de-utilizare-DigiSigner-One-Q2-2015.pdf).
