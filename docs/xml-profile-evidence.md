# XML signature profile evidence

Evidence date: 2026-12-09. Scope: Signet issue #37 only. This review used public sources, static package inspection and synthetic local fixtures. No vendor software was installed or executed, no document was uploaded to an external validator, and no real token, PIN, personal certificate, private key, identity value or private document was inspected.

## Decision for Signet

`supported_profile=none`; user-signed XML is **unsupported**. The evidence does not establish all required parts of one interoperable profile: a named recipient workflow requiring user-signed XML, recipient-required algorithms, exact reference/placement rules, and disposable DigiSign signed-XML bytes. Therefore Signet must fail closed and must not choose a default XAdES profile.

Established narrower facts:

- DigiSign's current public video instructions describe an XML signing UI with format `XML`, attached signature `Da`, standard `XADES`, algorithm `SHA-256`, and the DigiSign timestamp option. This is vendor UI guidance, not output-byte evidence or recipient acceptance.
- ONRC electronic registration requires a qualified electronic signature, but the inspected public PFA forms are PDF and the inspected unauthenticated portal bundle exposes PDF-oriented signing/upload evidence. No public ONRC user-signed XML profile was found.
- RO e-Factura accepts an issuer's invoice XML, then the Ministry of Finance applies its own electronic signature/seal. Recipient validation concerns that Ministry signature over the invoice XML; it is not evidence that the issuer must XML-sign the invoice before upload.
- Regulation (EU) 2026/248 is a public-sector recognition floor for advanced signature formats. It is not a recipient integration profile and does not establish compatibility with DigiSign output.

## Acceptance-criteria map

| Issue #37 criterion | Evidence-backed outcome |
| --- | --- |
| Record recipient-required algorithms, reference rules and a disposable vendor fixture or mark the profile unsupported | **Marked unsupported.** Partial vendor settings and partial recipient validation facts are recorded below; recipient-required cryptographic algorithms, exact reference rules and disposable DigiSign output bytes were not established. |
| Document independent validator and source evidence | **Documented.** The recipient oracle for RO e-Factura Ministry signatures and independent general XAdES validator candidates are identified with sources and local-tool limits. No validation is claimed because no suitable fixture exists. |
| Do not guess compatibility | **Applied.** Library capabilities, standards conformance, legal recognition and vendor UI labels are not treated as compatibility evidence. X01 and X07 are blocked, not passed. |

## Required profile record

| Profile field required before support | Recorded result |
| --- | --- |
| Named recipient workflow requiring user-signed XML | **Not established.** ONRC and RO e-Factura evidence does not require a user-created XMLDSig/XAdES signature in the inspected public sources. |
| Signature packaging and placement | **Not established for a recipient.** DigiSign instructions say attached signature `Da`; RO e-Factura uses a detached Ministry signature file for validation. These are different facts and neither is a user-signing recipient profile. |
| XAdES version and level | **Not established.** The vendor video says `XADES` only; it does not identify ETSI EN 319 132-1 v1.3.1, ETSI TS 103 171 v2.1.1, B-B/B-T/B-LT/B-LTA, or another conformance claim. |
| Digest algorithm | **Vendor UI evidence only:** `SHA-256`. No recipient-required digest algorithm was established. |
| Signature method | **Not established.** `SHA-256` in the vendor UI does not identify the XMLDSig `ds:SignatureMethod` URI or padding/signature algorithm. |
| Canonicalization | **Not established.** ETSI EN 319 132-1 permits multiple canonicalization methods for `ds:SignedInfo`; no recipient or vendor output bytes identified the required one. |
| Transforms | **Not established.** No recipient transform allowlist or vendor output transform list was established. |
| Reference URIs and covered nodes | **Not established.** XAdES requires a `ds:Reference` over `SignedProperties` typed `http://uri.etsi.org/01903#SignedProperties`, but the payload reference URI, covered node set, document position and unsigned-node policy remain recipient/profile-specific. |
| Timestamp and long-term validation behavior | **Vendor UI evidence only:** the instructions select the DigiSign timestamp option. Exact token placement, XAdES level, TSA chain and validation requirements are unproven. |
| Disposable vendor fixture | **Missing.** No DigiSign signed-XML bytes with application version/settings and no personal data were available. |
| Recipient acceptance | **Missing.** No written acceptance rules or authenticated disposable-recipient test result was available. |

## Vendor evidence

### Current instructions and XML video

[DigiSign's instructions page](https://digisign.ro/suport/instructiuni/) links `Instrucțiuni de Semnare fișier XML și verificare Semnatură în DigiSigner ONE` to [the official XML video](https://youtu.be/ZK8C9MLR_p4). Public metadata read with `yt-dlp` on 2026-12-09 reported id `ZK8C9MLR_p4`, title `DigiSign - Ghid semnare fisier XML si verificare semnatura in Digisigner ONE - XAdES`, upload date `20260618`, duration `67` seconds. The description instructs the user to select `Semnare P7M/P7S/XML`, format `XML`, attached signature `Da`, standard `XADES`, algorithm `SHA-256`, and `Aplica marca termporala Digisign`.

Established: DigiSign publicly presents XML signing and verification in DigiSigner ONE with those UI selections.

Not established: application version used in the video, exact XAdES version/level, output extension/package, canonicalization, transforms, `ds:Reference` URIs, signed-node coverage, `ds:SignatureMethod` URI, TSA details, recipient acceptance or reusable output bytes.

### Manual evidence

The linked DigiSigner ONE manual v1.4.1 was retrieved in [Romanian](https://digisign.ro/uploads/Manual-de-utilizare-DigiSigner-One-Q2-2015.pdf) (SHA-256 `b9b853f72f8df97ee8862ea8ff97d625a3d91f16eced0e1375cc3b5957092aee`) and [English](https://digisign.ro/uploads/Manual-de-utilizare-DigiSigner-One-Q2-2015-EN.pdf) (SHA-256 `1de5e55d0046024de708141934dc68201dc717e0d56ec50f80717ff19bc370ce`). Text extraction found no `XML` or `XAdES` occurrence. Page 2 describes signed files as `.p7s/.p7m` or PDF and lists PKCS#7, CAdES and PAdES among the standards.

Established: the manual is incomplete for the current XML feature.

Not established: absence of XML support in the current application. The newer public video contradicts using the manual as a negative proof.

### Public package static inspection

The [public vendor package index](https://ftp.digisign.ro/) lists `DigiSigner/1.0.4.64/DigiSignerOne_x64.msi`, last modified 2026-05-21, SHA-256 `97987e600920cf8d66fd45e05e4deceaa7e4114514655bc3c18f36953f8885b8`. The locally inspected MSI had the same hash. Static extraction only; no installation or execution.

The embedded cabinet had SHA-256 `38b90430a169fc07052e74dd46882f3596412b875223bf5a87822aed617187c8`. Relevant extracted files included:

- `DigiSignerOne.exe`, file/product version `1.0.4.64`, SHA-256 `72d75370161fc01500509acd6c185d371d63a99b2bb3bf9b8141f7738e9fee01`;
- `nsoftware.SecureBlackbox.dll`, product `SecureBlackbox 2024 .NET Edition`, file/product version `24.0.9470.0`, SHA-256 `b0af78867a7625c495097f45c957ebd50a08b5178aed731ad057e794a50e0e11`;
- `SecureBlackBox_PKCS11Proxy.dll` and `System.Xml.dll`, among other application/runtime assemblies.

Read-only .NET metadata inspection of `nsoftware.SecureBlackbox.dll` found `nsoftware.SecureBlackbox.XAdESSigner` and `nsoftware.SecureBlackbox.XAdESVerifier` type definitions. The library vendor's [XAdESSigner documentation](https://cdn.nsoftware.com/help/SBJ/cs/XAdESSigner.htm) says the component creates XAdES signatures and supports ETSI EN 319 132, earlier XAdES versions, baseline and older profiles, external timestamps and RSA/ECDSA/SHA256-512 families. Metadata parsing of `DigiSignerOne.exe` failed with `BadImageFormatException: Illegal tables in compressed metadata stream`, so no application call path or settings were recovered.

Established: the current public package bundles an XAdES-capable library.

Not established: that DigiSigner ONE calls those classes for the XML UI, what parameters it passes, what bytes it emits, or whether any recipient accepts those bytes. This is not compatibility evidence.

## Recipient and legal evidence

### ONRC registration

The [ONRC PFA requirements](https://onrc.ro/index.php/ro/inmatriculari/persoane-fizice/persoane-fizice-autorizate-pfa) state that the registration application may be signed holographically or with a qualified electronic signature, and that an application transmitted electronically through the online-services portal or email is signed with a qualified electronic signature. On 2026-12-09 the linked blank forms [11-10-180](https://onrc.ro/templates/site/formulare/11-10-180.pdf), [anexa_1_inregistrare_fiscala](https://onrc.ro/templates/site/formulare/anexa_1_inregistrare_fiscala.pdf) and [11-10-141](https://onrc.ro/templates/site/formulare/11-10-141.pdf) were returned as `application/pdf`.

[Law 265/2022, articles 82-83](https://legislatie.just.ro/Public/DetaliiDocument/288036) likewise requires holographic or qualified electronic signature for registration applications/constitutive acts and qualified electronic signature for electronic registration. It does not specify XML, XMLDSig or XAdES.

The unauthenticated [ONRC portal](https://myportal.onrc.ro/) frontend bundle [361.9f8a1515dc7d42f7.js](https://myportal.onrc.ro/361.9f8a1515dc7d42f7.js), retrieved on 2026-12-09, was 9,235,405 bytes with SHA-256 `b9cb73406949e51b41ea8e811181ce1035ea55a5a719b0d6cb933014dac2ac90`. Static inspection found no lowercase/uppercase `xades` string, one signing-upload input template with `accept="application/pdf"`, visible `Format PDF`, and multiple PDF upload handling paths. The only file-extension use of `.xml` relevant to files was in a previewable-file list; `text/xml` appeared in document download handling, not in an XML signing accept rule.

Established: the inspected public ONRC evidence is PDF-oriented and does not publish a user-signed XML profile.

Not established: backend or authenticated behavior, future frontend assets, or proof that no portal-only XML path exists. This is absence of public evidence, not a negative proof.

### RO e-Factura

[OUG 120/2021, article 4, consolidated](https://legislatie.just.ro/Public/DetaliiDocument/284216) states that when a transmitted invoice respects the required structure, the Ministry of Finance electronic seal is applied and the original invoice is the XML file accompanied by that Ministry seal. [OMF 1365/2021 procedure](https://legislatie.just.ro/Public/DetaliiDocument/257137) says the issuer prepares an XML invoice conforming to EN 16931 and ROCIUS, transmits it through the system, and the original is provided as a ZIP containing the XML and the Ministry signature.

The official [RO e-Factura API presentation](https://www.mfinante.gov.ro/static/10/eFactura/prezentare%20api%20efactura.pdf), SHA-256 `cabd5fa5b45a8fe75071632a4b09317f30613f8ca49f05c323ab82ca87cc67c9` when retrieved on 2026-12-09, says the download ZIP contains two XML files: one with the original invoice or errors and one with the Ministry electronic signature. Its validation section uses `POST https://api.anaf.ro/api/validate/signature` with multipart fields `file` (invoice XML) and `signature` (XML containing the signature applied to the invoice XML).

The official [signature-validation Swagger document](https://www.mfinante.gov.ro/static/10/eFactura/validaresemnatura.html), SHA-256 `a8173e8628c7efc43fc835404ed5f7080bc45e0ba382f5b523e54010132dd93e` when retrieved on 2026-12-09, describes `/api/validate/signature` as validating a **detached** electronic signature for an XML file. It requires the same two multipart fields. The public [ANAF XML signature validator](https://www.anaf.ro/xmlsignature/) exposes corresponding upload inputs for the invoice XML and signature XML. The [technical-information page](https://www.mfinante.gov.ro/web/efactura/informatii-tehnice) also links a standalone signature-checking application `verifstandalone.zip`; the package retrieved on 2026-12-09 was 60,107,064 bytes, SHA-256 `535b89458c8b0e5a488f9d779ffd9424ea09f32b47ed0f183e3de885c5153dd3`, containing `verifsignature.jar`, a bundled JDK 11 and `start.bat`. It was not executed.

Established: RO e-Factura recipient-side validation expects the invoice XML and a separate detached Ministry signature XML. This is a validation oracle for the Ministry-sealed result.

Not established: issuer-side XML signing, the exact XMLDSig/XAdES algorithms/canonicalization/transforms/reference rules, or DigiSign compatibility. No file was uploaded to the public service and the standalone package was not run, so validator behavior is documented but not verified here.

### EU recognition floor and standards

[Commission Implementing Regulation (EU) 2026/248](https://eur-lex.europa.eu/eli/reg_impl/2026/248/oj) Article 1(1) requires recognition of advanced electronic signatures using Annex I formats when Member States require such signatures for public-sector online services; Article 1(1) applies from 2027-02-23. Annex I lists the XAdES Baseline Profile in ETSI EN 319 132-1 v1.3.1. Article 1(2) requires recognition of Annex II transitional XAdES baseline signatures under ETSI TS 103 171 v2.1.1, except clause 9 and at B/T/LT level, when created before 2028-02-23.

[W3C XML Signature 1.1](https://www.w3.org/TR/xmldsig-core1/) defines core validation as reference validation plus cryptographic validation of `SignedInfo`; generation chooses transforms, references and digest algorithms. [ETSI EN 319 132-1 v1.3.1](https://www.etsi.org/deliver/etsi_en/319100_319199/31913201/01.03.01_60/en_31913201v010301p.pdf), SHA-256 `83fc87ee09de90274131a1f60cb73edb742cebc7cd8961342586ed06133664c5` when retrieved on 2026-12-09, requires a `ds:Reference` that protects `SignedProperties` and carries type `http://uri.etsi.org/01903#SignedProperties`; it also permits multiple canonicalization and transform choices. [W3C XML Signature Best Practices](https://www.w3.org/TR/xmldsig-bestpractices/) warns that applications must check both the name and position of referenced elements to mitigate wrapping attacks.

Established: standards define the dimensions a concrete profile must pin down, and EU law supplies a recognition floor where a public-sector service requires an advanced signature.

Not established: which Romanian recipient workflow requires user-signed XML, which exact options that recipient accepts, or whether DigiSign output matches them.

## Independent validator documentation

Validator roles must not be conflated:

1. **Recipient oracle for RO e-Factura Ministry signatures:** the official ANAF/MF `/api/validate/signature` web validator or official `verifstandalone.zip` application. This is authoritative for the Ministry-sealed invoice pair, but it is recipient-specific and is not a general XAdES compatibility validator. External upload requires separate authorization; the standalone package was not executed here.
2. **Independent general XAdES validator candidate:** [EU DSS](https://ec.europa.eu/digital-building-blocks/DSS/webapp-demo/doc/dss-documentation.html). The documentation exposes `XMLDocumentValidator` and says DSS loads/parses XAdES 1.3.2/1.4.1, 1.2.2 and 1.1.1 by default. [DSS releases](https://ec.europa.eu/digital-building-blocks/sites/spaces/DIGITAL/pages/467109114/DSS+releases) list version `6.5.1` in October 2026; the project is open-source LGPL-2.1. DSS is the preferred future independent validation candidate because it is maintained, XAdES-aware and independent of Signet and DigiSign. Java `21.0.12.1` is present locally, but `mvn` is absent and no DSS runtime was configured or used.
3. **Secondary cross-check candidate:** [SignXML](https://xml-security.github.io/signxml/) documents XMLDSig and XAdES signing/verification APIs. Python `3.13.7` is present but has no `signxml` module installed. Installation and use were not authorized or needed without a fixture.
4. **Insufficient alone:** `dotnet` `10.0.404` is present, but Microsoft documents `SignedXml` as XMLDSig support, and Microsoft archived guidance states that .NET `SignedXml` does not support XAdES. `xmlsec1` is absent from `PATH`. Neither was used.

No independent cryptographic validation of DigiSign output or recipient output is claimed. There was no suitable fixture to validate.

## X01/X07 source-case map and local verification

| Source case | Result in this issue |
| --- | --- |
| X01 | **Blocked, not passed.** There is no accepted profile or disposable signed fixture, so an independent validator cannot verify the same expanded node and digest. |
| X07 | **Blocked, not passed.** There is no disposable DigiSign XML output and no Signet XML output, so cross-verification is impossible. |
| Fail-closed side-effect check | **Passed for the current foundation CLI.** The synthetic fixture is inline in the test and contains no personal data. |

Commands run in this worktree on 2026-12-09:

```text
cargo test --locked xml_signing_is_fail_closed_until_a_profile_is_supported -- --nocapture
```

Result: pass, `1 passed; 0 failed; 9 filtered out` in `tests/cli.rs`. The test writes synthetic XML to a unique temporary directory, invokes the unsupported `xml preview ... --operation sign ... --output ...` command shape, requires a nonzero exit, requires the output file not to exist, requires byte-identical input, and requires the fixture directory still to contain only the input file.

```text
cargo test --locked
```

Result: pass, 3 library tests plus 10 CLI/integration tests; no failures. This exercises the synthetic fail-closed XML case together with the existing local-file boundary regression suite. No external network, token, PIN, real certificate or external validator is used by these tests.

Additional checks run in this worktree: `cargo fmt --all -- --check` pass; `cargo clippy --locked --all-targets -- -D warnings` pass; `python -m unittest discover -s tests -p 'test_*.py'` pass (5 tests); `git diff --check` pass. Verification applies to worktree HEAD `ad83700`; `origin/main` was `6ad7411` and was ahead. As a compatibility check only, the same test was inserted into a temporary `git archive` copy of `origin/main` and `cargo test --locked xml_signing_is_fail_closed_until_a_profile_is_supported -- --nocapture` passed there (1 passed; 15 filtered out). Final integration with current upstream remains a separate handoff step.

## Remaining blockers and required next evidence

The profile gate can reopen only after all of the following exist:

1. A named recipient's current written XML acceptance rules or an authenticated disposable-recipient test fixture, including packaging/placement, accepted XAdES version/level, canonicalization, transforms, digest/signature-method URIs, reference URIs, covered nodes and timestamp/trust policy.
2. Disposable DigiSign signed-XML bytes produced in a disposable VM or similarly isolated host with exact application version/settings, synthetic input and no personal certificate or private data.
3. Successful local validation and node/digest inspection of those bytes with the documented independent validator, plus recipient-oracle validation when a recipient oracle applies.
4. A regression fixture or redacted structural snapshot that can be committed without personal data, plus exact tool versions and limitations.

## Non-claims

- `XADES` in a vendor UI is not proof of baseline level, canonicalization, reference coverage or recipient acceptance.
- `SHA-256` in a vendor UI is not a complete signature-method specification.
- A valid XML signature is not proof of trust, qualified status, recipient acceptance, document-wide coverage, timestamp validity or user consent.
- The presence of XAdES-capable SecureBlackbox types in the vendor package is library-capability evidence only.
- The ONRC bundle inspection is absence of public evidence, not proof that no authenticated/backend XML flow exists.
- No vendor, recipient, independent-validator or token interoperability is claimed here.
