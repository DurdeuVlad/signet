# 05 — XML signatures and verification

Status: **specified; XML profile and Rust/token integration unverified**. Checklist [05](../checklists/05-xml.md); shared [system contract](00-system-contract.md); shared trust [01](01-pdf-verification.md); signing mechanisms [08](08-certificates.md).

## Outcome and profile gate

Allow inspection, signing and verification of XMLDSig XML documents with the selected token certificate and exact signed-node identification. Support enveloped/enveloping/detached modes or XAdES **only when a recipient fixture and interoperable implementation establish the exact profile**; do not claim these variants merely because a library supports XML signing. DigiSign's current guidance lists XML signing and verification but does not, by itself, establish every canonicalization, transform or XAdES option.

## Interfaces

| Type | Proposed operation | Behavior |
| --- | --- | --- |
| Skill | `pfa-sign help xml`; `skills/xml/SKILL.md` | Inputs, selected profile, exact signed target, safe parser behavior, trust and recipient compatibility limits. |
| Eye | `pfa-sign xml preview INPUT --operation sign|verify --target-id ID [--output OUTPUT] [--plan-out PLAN] [--json]` | Offline inspect root, selected node, unique ID, reference URI, namespaces, canonicalization, transform policy, certificate fingerprint and input hash; does not execute transforms that access external resources, sign or write except explicitly requested plan. |
| Execute | `pfa-sign xml execute --plan PLAN [--json]` | Revalidate bytes, target identity, plan, certificate and authorization. Sign or verify the exact reference set; report what is signed, crypto and certificate trust separately. |
| MCP | `xml_preview`, `xml_execute` | Map to the same semantic operation; no arbitrary XPath execution or secret exposure. |

The immutable plan binds input hash, operation, profile/version, target element identifier, namespace-expanded element name, reference URI, allowed transform/canonicalization identifiers, hash/signature algorithm, certificate fingerprint, output destination and policy. The ID is not a trusted lookup unless uniqueness is verified across all ID-bearing attributes used by the chosen parser/profile. The user must review target identity and permitted unsigned content; plan integrity does not prove authorization.

## Rust ownership and flow

`signet-core::xml` owns profile policy, unique reference selection and result semantics. `signet-crypto::xml` wraps a vetted XMLDSig/XAdES implementation and maps its parse/verification results; `signet-platform::pkcs11` provides a signing operation with explicit prehash/mechanism semantics. A Rust or native-library candidate is selected only after verifying Windows x86-64 support, license, XML security, correct canonicalization, external signer integration, reproducible builds and independent interop. [SignXML](https://github.com/XML-Security/signxml) is useful prior art and an independent Python test tool, not a Rust runtime requirement.

1. Parse a bounded local byte snapshot. Reject DTDs/external entities and unsafe resource references by default; limit size, nesting, attributes, entity expansion and CPU. Only an explicit allowlist of transforms and digest/signature algorithms is accepted; unsupported transformations yield indeterminate/unsupported, never valid.
2. Build an unambiguous in-document ID map; identify the namespace-expanded target and all referenced elements. Display unsigned portions explicitly in preview. Reject duplicate IDs, reference mismatch, unexpected signatures and external URI references unless a later vetted profile explicitly requires them.
3. Build and authorize a plan. On execution re-read and compare SHA-256, re-resolve target and policy, verify certificate and key. Produce canonicalized signed reference bytes and signature using a vetted library and token mechanism; no private key export.
4. Verify each reference digest and signature, then validate the certificate path, relevant revocation and timestamp under shared policy. Return exact signed element identities, coverage, signer fingerprint, XML integrity and trust separately. The application must consume the verified signed nodes, not a similarly named unsigned node.
5. Publish the exact output only to the non-existing planned destination. An uncertain token result is `unknown` and is not automatically repeated. Verification is read-only; it must not persist extracted document content or upload inputs.

## Acceptance matrix

| ID | Action / fixture | Required observation |
| --- | --- | --- |
| X01 | Accepted profile and single unique signed node | Independent XML validator verifies same expanded node and digest; output trust shown separately. |
| X02 | Signature wrapping, duplicate IDs, substituted namespace or reference target | Verification rejects or is indeterminate; never expose attacker-controlled node as signed. |
| X03 | Change a signed value; add an unsigned sibling | Signed mutation invalid; sibling explicitly marked unsigned, not represented as signed. |
| X04 | DTD, external entity, URL reference, unsafe transform, excessive depth or bytes | Bounded local failure; no network, file disclosure, token operation or output. |
| X05 | Unknown algorithm/profile, untrusted or revoked certificate, no revocation evidence | Explicit unsupported/invalid/indeterminate according to shared policy. |
| X06 | Changed input/target/certificate, expired plan, existing output | Reject before signing; no output overwrite. |
| X07 | Disposable DigiSign XML output and Rust output | Independent cross-verification using the actual recipient profile; record exact versions and limitations. |

## Gates and rollback

Define the profile using real non-sensitive DigiSign and recipient fixtures before picking canonicalization and transform defaults. Prove the Rust adapter can use SafeNet without exporting the key and distinguish raw signature from prehashed data. Candidate libraries must be reviewed for wrapping and parser behavior; a successful positive fixture is insufficient. Rollback disables XML operations and preserves all user documents and credentials. Do not send XML documents to an external validator without explicit authorization.

Sources: [W3C XML Signature 1.1](https://www.w3.org/TR/xmldsig-core1/), [SignXML](https://github.com/XML-Security/signxml), [DigiSign instructions](https://digisign.ro/suport/instructiuni/).
