# DigiSigner ONE encryption envelope evidence

Evidence date: 2026-12-09. Scope: Signet issue #44 only. This document records what could be established without installing or running vendor software and without inspecting the user's real token, saved certificate, PIN, private keys, identity data or real documents.

## Decision for Signet

- `digisign-compatible` remains an **unsupported** envelope profile. Primary evidence establishes the vendor's `.p7e` file presentation, multi-recipient encryption feature, an `AES-256` UI selection in the vendor's 2018 video, and application-wide vendor claims of PKCS#7-family standard support. It does **not** establish the exact ASN.1 content type, cipher mode, padding, recipient key-wrap mechanism or authentication/integrity behavior of a DigiSigner ONE encryption output.
- The user-specific token encryption-key capability is **unknown**, not absent. DigiSign documents that an encryption certificate can be installed on an existing or new eToken, but this task was not authorized to inspect the real token or perform the live token test. A separately authorized disposable live-token test is required.
- A signing certificate must never be treated as evidence of encryption capability. [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.3) separates `digitalSignature` from `keyEncipherment`, `dataEncipherment` and `keyAgreement`; certificate/key selection must check the actual usage and private-key capability.
- Signet must not label an independent OpenSSL/CMS profile as DigiSigner-compatible until a disposable vendor-generated fixture has been parsed and cross-tested in both directions.

## Acceptance-criteria map

| Issue #44 criterion | Evidence-backed outcome |
| --- | --- |
| Identify actual vendor envelope and algorithms using disposable fixtures or report unsupported | **Reported unsupported.** Some vendor facts are established below, but the actual wire envelope remains unproven because no disposable DigiSigner-generated fixture or vendor format specification/test vector was available. |
| Confirm whether an appropriate token encryption key exists | **Unknown / needs separately authorized test.** Vendor documentation establishes token-hosted encryption certificates as a supported product path; it does not prove the user's token has one. |
| Do not infer encryption capability from a signing certificate | **Established as a rule.** The vendor sells a distinct encryption-certificate product and RFC 5280 key usages are distinct. No inference from the signing certificate was made. |

## Primary vendor evidence

### DigiSigner ONE manual v1.4.1

Sources: [English manual](https://digisign.ro/uploads/Manual-de-utilizare-DigiSigner-One-Q2-2015-EN.pdf), SHA-256 `1de5e55d0046024de708141934dc68201dc717e0d56ec50f80717ff19bc370ce`; [Romanian original](https://digisign.ro/uploads/Manual-de-utilizare-DigiSigner-One-Q2-2015.pdf), SHA-256 `b9b853f72f8df97ee8862ea8ff97d625a3d91f16eced0e1375cc3b5957092aee`.

Established:

- The manual lists PKCS#7, CAdES, PAdES, PKCS#11, PKCS#12, Microsoft CryptoAPI and X.509 v3 as cryptographic standards.
- It lists integrated AES, DES, 3DES, SHA-1, SHA-256 and RSA 2048 security algorithms.
- It says files can be encrypted for one or more recipients and instructs the user to select an encryption algorithm and recipient certificate(s).
- It documents overwrite prompts and an encrypt-and-delete-original operation, both of which Signet must not copy silently.

Not established: the encryption output extension, exact ASN.1/CMS content type, cipher mode, padding, key wrap, recipient identifier form, authentication behavior or current dropdown values. The algorithm list is application-wide and does not by itself prove every algorithm is available for file encryption. Because the manual is from 2015, it is not proof of the current implementation by itself.

### Official encryption video

Source: DigiSign's [instructions page](https://digisign.ro/suport/instructiuni/) links `Instrucțiuni Criptare și Decriptare fișiere folosind Certificat de Criptare în DigiSigner ONE` to [the official video](https://youtu.be/zqi13_Z8sYY), titled `Criptare-Decriptare cu Digisigner One`, uploaded 2018-12-07. Local downloaded copy SHA-256: `f982b34df7b45e82cceee7c7e41ae4402b54c85c9a8f3b1cf3a7eac4c3f5ba84`.

Established from extracted frames:

- At about 8 seconds, the encryption screen shows `Algoritm criptare` set to `AES-256`.
- At about 16 seconds, the save dialog uses a filename ending `.p7e` and save type `Fisier criptat (*.p7e)`.
- At about 36 seconds, the decrypt open dialog filters `Fisiere p7e (*.p7e)`.

Not established: the video does not expand the algorithm dropdown, expose output bytes, or identify the CMS content type, cipher mode, padding, key wrap or authentication. The video is from 2018 and is not proof of the current implementation by itself.

### Distinct encryption certificate and possible eToken storage

Sources: [encryption-certificate product page](https://digisign.ro/produse-servicii/certificate-criptare/); [encryption-certificate procedure PDF](https://digisign.ro/uploads/Obtinere_certificat_criptare.pdf), SHA-256 `c07b451ae4ce94734a68c4420888c50c62a1bb9e0bb922c27e093b9580f9c520`; [English web procedure](https://digisign.ro/instructions-obtain-encryption/).

Established:

- DigiSign sells a distinct `Certificat Digital Criptare` and says DigiSigner ONE can encrypt files for one or more recipients.
- The procedure says an encryption certificate may be used on an existing eToken or a new eToken, is issued in `.p12` format, and can be imported onto an eToken with SafeNet Authentication Client.

Not established: whether the user's existing token actually contains such a certificate/private key, what mechanisms that key supports, or whether Signet can use it without export. This requires the separately authorized live-token test.

### Public vendor package inspection

Sources: [public vendor package index](https://ftp.digisign.ro/) and its x64 MSI entry `DigiSigner/1.0.4.64/DigiSignerOne_x64.msi`, SHA-256 `97987e600920cf8d66fd45e05e4deceaa7e4114514655bc3c18f36953f8885b8`.

Established by static extraction only, with no installation or execution:

- The downloaded MSI hash matched the vendor-published index entry.
- The archive contains `DigiSignerOne.exe` file version `1.0.4.64` and `nsoftware.SecureBlackbox.dll`, product `SecureBlackbox 2024 .NET Edition`, file version `24.0.9470.0`, SHA-256 `b0af78867a7625c495097f45c957ebd50a08b5178aed731ad057e794a50e0e11`.

The MSI contains signature streams, but Authenticode validation was not completed in this environment. Package provenance evidence here is the vendor HTTPS index plus the matching SHA-256, not publisher-signature validation.

Not established: normal metadata parsing of the main executable failed and no ordinary import table was visible, so the application configuration was not recovered. The bundle proves a cryptographic library is present, not which classes, parameters or modes DigiSigner ONE uses for file encryption.

### SecureBlackbox library documentation

Sources: [SecureBlackbox 2024 .NET `MessageEncryptor`](https://cdn.nsoftware.com/help/SBJ/cs/MessageEncryptor.htm), [legacy certificate-encryption how-to](https://cdn.nsoftware.com/help/legacy/sbb/ref_howto_pki_pkcs7_encrypt.html), and [legacy algorithm property reference](https://cdn.nsoftware.com/help/legacy/sbb/ref_cl_messageencryptor_prp_algorithm.html).

Established: the library vendor documents certificate-based encryption as binary PKCS#7 `EnvelopedData`, multi-recipient encryption, an `AES256` algorithm constant, and an authenticated certificate-encryption option in newer APIs.

Not established: this is library capability/documentation, not proof that DigiSigner ONE calls that API or chooses authenticated encryption. It cannot be used to claim DigiSigner wire compatibility.

## Independent synthetic CMS fixture results

These fixtures are not vendor output. They were generated only to establish what an independent CMS implementation emits and which integrity behaviors must not be assumed. Environment: Windows Git Bash, OpenSSL `3.2.4 11 Feb 2025`, platform `mingw64`. All keys, certificates and plaintext were synthetic and disposable; nothing was committed to the repository.

Commands actually run in a fresh temporary directory, with Git Bash subject escaping:

```sh
printf 'synthetic disposable CMS fixture; no real document or identity\n' > plaintext.txt
for n in one two unrelated; do
  openssl req -x509 -newkey rsa:2048 -keyout "$n.key" -out "$n.crt" -days 2 -nodes \
    -subj "//CN=Signet synthetic recipient $n" \
    -addext "keyUsage=critical,keyEncipherment" >/dev/null 2>"req-$n.err"
done
openssl cms -encrypt -binary -in plaintext.txt -outform DER \
  -out envelope-aes256-cbc.der -aes256 one.crt two.crt
openssl cms -encrypt -binary -in plaintext.txt -outform DER \
  -out envelope-aes256-gcm.der -aes-256-gcm one.crt
openssl cms -encrypt -binary -in plaintext.txt -outform DER \
  -out envelope-des3.der -des3 one.crt
openssl cms -cmsout -print -inform DER -in envelope-aes256-cbc.der \
  -out cms-print.txt
openssl cms -decrypt -binary -inform DER -in envelope-aes256-cbc.der \
  -recip one.crt -inkey one.key -out decrypted-one.txt
openssl cms -decrypt -binary -inform DER -in envelope-aes256-cbc.der \
  -recip two.crt -inkey two.key -out decrypted-two.txt
openssl cms -decrypt -binary -inform DER -in envelope-aes256-cbc.der \
  -recip unrelated.crt -inkey unrelated.key -out decrypted-unrelated.txt
```

The CBC tamper probe wrote mutated copies with this Python loop and decrypted each copy with recipient one's key:

```python
from pathlib import Path
src = Path('envelope-aes256-cbc.der').read_bytes()
for pos in range(776, 790):
    mutated = bytearray(src)
    mutated[pos] ^= 1
    Path(f'tampered-{pos}.der').write_bytes(mutated)
```

The equivalent GCM probe mutated offsets `len(src) - 80` through `len(src) - 9` of `envelope-aes256-gcm.der` and decrypted each mutated copy separately. Every mutated output path was new and inside the disposable fixture directory.

Observed results:

- AES-256-CBC encryption exited `0`; the 838-byte DER envelope had SHA-256 `d61efdc02bf195a8542b700c52f63adc29eda16c1b7c502b585d67b766947f7c`. OpenSSL reported content type `pkcs7-envelopedData (1.2.840.113549.1.7.3)`, two `rsaEncryption (1.2.840.113549.1.1.1)` key-transport recipient entries, inner content type `pkcs7-data (1.2.840.113549.1.7.1)`, and content encryption algorithm `aes-256-cbc (2.16.840.1.101.3.4.1.42)`.
- Decrypting that two-recipient CBC envelope with recipient one's or recipient two's synthetic private key returned exit code `0` and byte-identical plaintext. The unrelated key returned exit code `4` with `Error decrypting CMS using private key`; OpenSSL still created a zero-length output file. A future implementation must write to an owned temporary location and publish only after success rather than exposing partial or empty files as results.
- Flipping one bit at each byte offset 776 through 789 of the CBC fixture produced decrypt exit code `0`, a 63-byte output, and plaintext different from the original in every case. This is direct evidence that this CBC envelope did not provide authentication or tamper detection. This is the E03 legacy-integrity concern; it says nothing about whether DigiSigner uses CBC.
- AES-256-GCM encryption exited `0`; the 509-byte DER envelope had SHA-256 `fc963d35c2401f743c5b690d1b7ba9aa330d12774732278f13264cbef76920ae`. OpenSSL reported content type `id-smime-ct-authEnvelopedData (1.2.840.113549.1.9.16.1.23)` and content encryption algorithm `aes-256-gcm (2.16.840.1.101.3.4.1.46)`. Normal decryption was byte-identical. Bit flips in the tested ciphertext/tag positions produced decrypt exit code `4` and `Error decrypting CMS structure`; no undetected corruption was observed. In these probes, OpenSSL nevertheless left plaintext bytes in the directly named output file on authentication failure, reinforcing that plaintext must not be published before authentication succeeds.
- Triple-DES encryption produced `pkcs7-envelopedData` with `des-ede3-cbc (1.2.840.113549.3.7)`, another unauthenticated legacy CBC profile. This does not establish current DigiSigner behavior.

Standards context: [RFC 5652 section 6](https://www.rfc-editor.org/rfc/rfc5652#section-6) defines `EnvelopedData` as encrypted content plus encrypted content-encryption keys for recipients. [RFC 5083](https://www.rfc-editor.org/rfc/rfc5083) defines `Authenticated-EnvelopedData`; [RFC 5084](https://www.rfc-editor.org/rfc/rfc5084) covers AES-GCM/CCM use with CMS authenticated-enveloped-data. Therefore the words “PKCS#7”, “CMS” and “AES-256” are insufficient to infer integrity behavior or exact wire compatibility.

The fixture hashes above identify the exact local disposable artifacts observed during this review. They are not stable expected values for a rerun because fresh keys and cryptographic randomness are generated each time.

## Source-case map

| Source case | Result in this issue |
| --- | --- |
| E03 | **Reference evidence only.** The independent CBC fixture demonstrates the legacy unauthenticated-integrity hazard and the required `not_provided` reporting if such a profile is ever explicitly enabled. It does not establish that DigiSigner uses CBC. |
| E07 | **Not performed as a cross-test.** There was no disposable DigiSigner-generated fixture to parse or cross-decrypt, and running/installing the vendor application was outside authority. The OpenSSL results are independent reference behavior in one implementation only, not a vendor interoperability result. |
| E08 | **Not authorized and not performed.** The real token, saved certificate and PIN were not inspected. User token encryption-key capability remains unknown. |

## Dependent work state

The vendor-specific portions of #45 through #48 are blocked or need input until exact vendor-format evidence exists. #49 remains the correct owner for independent/vendor cross-tests and the separately authorized live-token proof. Independent authenticated CMS implementation work is not ruled out by this evidence, but it must not use the `digisign-compatible` label or claim vendor interoperability before cross-fixtures exist.

## Remaining blockers and required next evidence

Vendor-specific interoperability remains blocked until at least one of these evidence sources is available:

1. A separately authorized run of DigiSigner ONE in a disposable VM or host explicitly approved for that test, using only disposable test certificates and synthetic plaintext, producing `.p7e` fixtures without touching the user's real machine or real token material;
2. Vendor-supplied format documentation or test vectors that state the exact ASN.1 content type, cipher mode/padding, key wrap, recipient identification and authentication behavior; or
3. A disposable vendor-generated fixture supplied for analysis that contains no real document, identity data or private key.

The token-key question additionally requires a separately authorized live-token test. That test must enumerate public certificate/key capabilities without printing personal certificate subjects, token serials, PINs or private-key attributes, then prove decryption/unwrap behavior with a disposable fixture. Until then, no token encryption capability is confirmed.

## Non-claims

- `.p7e` is evidence of the vendor-presented file extension, not proof of the ASN.1 structure.
- `AES-256` in the UI is evidence of a displayed algorithm label, not proof of CBC, GCM, padding or authentication.
- The bundled SecureBlackbox library is evidence of a vendor dependency, not proof of the application call path or parameters.
- The independent OpenSSL fixtures prove reference CMS behavior only; they are not DigiSigner cross-fixtures.
- No encryption, token interoperability, recipient trust, certificate validation, or live token support is claimed here.
