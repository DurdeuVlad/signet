# 05 — XML signatures and verification

Status: **unsupported; no recipient/vendor XML signature profile established**. Checklist [05](../checklists/05-xml.md); shared [system contract](00-system-contract.md); shared trust [01](01-pdf-verification.md); signing mechanisms [08](08-certificates.md).

## Outcome and profile gate

Allow inspection, signing and verification of XMLDSig XML documents with the selected token certificate and exact signed-node identification. Support enveloped/enveloping/detached modes or XAdES **only when a recipient fixture and interoperable implementation establish the exact profile**; do not claim these variants merely because a library supports XML signing. DigiSign's current guidance lists XML signing and verification but does not, by itself, establish every canonicalization, transform or XAdES option.

## Profile determination — 2026-12-09

**Result: `supported_profile=none`; XML signing is unsupported.** No named recipient workflow requiring user-signed XML was established with recipient-specific algorithm, reference and placement rules, and no disposable DigiSign signed-XML fixture was available under the no-install, no-upload, no-personal-certificate and no-real-signature constraints. The reviewed evidence establishes only narrower facts: ONRC requires qualified electronic signatures for electronic registration while the inspected public forms/portal evidence is PDF-oriented; RO e-Factura receives an issuer XML invoice, applies the Ministry of Finance electronic seal/signature, and validates that artifact through a separate signature input; DigiSign's current video describes an attached-signature XAdES XML option with `SHA-256` and a vendor timestamp; and Regulation (EU) 2026/248 supplies a public-sector XAdES baseline recognition floor. None of these establishes DigiSign output bytes, exact canonicalization, transforms, reference URIs, covered nodes, signature-method URI or recipient acceptance.

Detailed evidence, the independent-validator selection and the X01/X07 source-case results are in [XML profile evidence](../docs/xml-profile-evidence.md). The intended behavior is fail-closed: the CLI exposes no XML signing operation. X01, X07 and profile-dependent implementation are blocked, not passed.

Evidence required before reopening the profile gate: a named recipient's current written acceptance rules or authenticated test fixture; disposable DigiSign signed-XML bytes with exact application version/settings and no personal data; local independent validation of those bytes; and exact XAdES version/level, packaging, canonicalization, transform, digest, signature-method, reference-placement and signed-node rules. Until all exist, no default XAdES profile may be chosen.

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

Sources: [W3C XML Signature 1.1](https://www.w3.org/TR/xmldsig-core1/), [ETSI EN 319 132-1 v1.3.1](https://www.etsi.org/deliver/etsi_en/319100_319199/31913201/01.03.01_60/en_31913201v010301p.pdf), [ETSI TS 103 171 v2.1.1](https://www.etsi.org/deliver/etsi_ts/103100_103199/103171/02.01.01_60/ts_103171v020101p.pdf), [Commission Implementing Regulation (EU) 2026/248](https://eur-lex.europa.eu/eli/reg_impl/2026/248/oj), [SignXML](https://github.com/XML-Security/signxml), [DigiSign instructions](https://digisign.ro/suport/instructiuni/), [DigiSign XML video](https://youtu.be/ZK8C9MLR_p4), [DigiSigner ONE manual 1.4.1](https://digisign.ro//uploads/Manual-de-utilizare-DigiSigner-One-Q2-2015.pdf), [ONRC PFA requirements](https://onrc.ro/index.php/ro/inmatriculari/persoane-fizice/persoane-fizice-autorizate-pfa), [ONRC portal frontend bundle](https://myportal.onrc.ro/361.9f8a1515dc7d42f7.js), [Law 265/2022](https://legislatie.just.ro/Public/DetaliiDocument/288036), [OUG 120/2021 consolidated](https://legislatie.just.ro/Public/DetaliiDocument/284216), [OMF 1365/2021 procedure](https://legislatie.just.ro/Public/DetaliiDocument/257137), [ANAF XML signature validator](https://www.anaf.ro/xmlsignature/), [RO e-Factura API presentation](https://mfinante.gov.ro/static/10/eFactura/prezentare%20api%20efactura.pdf), [EU DSS documentation](https://ec.europa.eu/digital-building-blocks/DSS/webapp-demo/doc/dss-documentation.html), [DSS releases](https://ec.europa.eu/digital-building-blocks/sites/spaces/DIGITAL/pages/467109114/DSS+releases), [Microsoft SignedXml](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.xml.signedxml?view=windowsdesktop-10.0) and [.NET XAdES limitation](https://learn.microsoft.com/en-us/archive/blogs/alejacma/net-and-the-xades-standard).
