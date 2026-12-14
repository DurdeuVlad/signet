"""Generate synthetic revocation-evidence fixtures for verification tests.

Writes tests/revocation_data/mod.rs with hex-encoded constants: one signed PDF
whose signer chains through a synthetic intermediate CA, plus CRL and OCSP
evidence variants for that signer - good, revoked, stale, wrong-scope and
unauthorized-signer. The chain keys are ephemeral per run; only public
artifacts are committed, so all evidence must regenerate together.

Dev-time tool only: python-cryptography and openssl must be installed locally.
Generated artifacts are committed; CI never runs this script. Synthetic data
only - no real certificate, identity or private key material.
"""
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.ocsp import OCSPResponseBuilder, OCSPCertStatus
from cryptography.x509.oid import AuthorityInformationAccessOID, NameOID

ROOT = Path(__file__).resolve().parent.parent
OUT_MODULE = ROOT / "tests" / "revocation_data" / "mod.rs"
CAPACITY = 20000

NOW = datetime.now(timezone.utc).replace(microsecond=0)
DAY = timedelta(days=1)


def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def cn(common_name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def make_cert(subject, issuer_name, issuer_key, subject_key, ca, serial,
              responder_extensions=False):
    usage = x509.KeyUsage(
        digital_signature=not ca,
        content_commitment=not ca,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=ca,
        crl_sign=ca,
        encipher_only=False,
        decipher_only=False,
    )
    builder = (
        x509.CertificateBuilder()
        .subject_name(cn(subject))
        .issuer_name(issuer_name)
        .public_key(subject_key.public_key())
        .serial_number(serial)
        .not_valid_before(NOW - DAY)
        .not_valid_after(NOW + 3650 * DAY)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(usage, critical=True))
    if responder_extensions:
        # Documentation-domain responder locations: an OCSP AIA entry plus a
        # CRL distribution point carrying one http URL and one ldap URL so
        # extraction tests cover both accepted and scheme-rejected disclosure.
        aia = x509.AuthorityInformationAccess([
            x509.AccessDescription(
                AuthorityInformationAccessOID.OCSP,
                x509.UniformResourceIdentifier("http://ocsp.example.com/")),
        ])
        crldp = x509.CRLDistributionPoints([
            x509.DistributionPoint(
                full_name=[
                    x509.UniformResourceIdentifier("http://crl.example.com/ca.crl"),
                    x509.UniformResourceIdentifier("ldap:///cn=revac,dc=example,dc=com"),
                ],
                relative_name=None, reasons=None, crl_issuer=None),
        ])
        builder = builder.add_extension(aia, critical=False)
        builder = builder.add_extension(crldp, critical=False)
    return builder.sign(issuer_key, hashes.SHA256())


def build_pdf(objects):
    pdf = bytearray(b"%PDF-1.3\n")
    offsets = []
    for index, body in enumerate(objects):
        offsets.append(len(pdf))
        pdf += f"{index + 1} 0 obj\n".encode()
        pdf += body
        pdf += b"\nendobj\n"
    xref = len(pdf)
    pdf += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode()
    for offset in offsets:
        pdf += f"{offset:010} 00000 n \n".encode()
    pdf += (
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R  >>\n"
        f"startxref\n{xref}\n%%EOF\n"
    ).encode()
    return bytes(pdf)


def sign_pdf(workdir, signer_cert, signer_key, ca_pem):
    signature = (
        "<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached "
        "/M (D:20260101120000Z) /ByteRange [0 0000000000 0000000000 0000000000] "
        f"/Contents <{'0' * CAPACITY}> >>"
    )
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R /AcroForm 4 0 R >>",
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 1 1] /Annots [6 0 R] >>",
        b"<< /Fields [5 0 R] >>",
        b"<< /FT /Sig /T (Parent) /Kids [6 0 R] >>",
        b"<< /Type /Annot /Subtype /Widget /T (Child) /Rect [0 0 0 0] /V 7 0 R >>",
        signature.encode(),
    ]
    pdf = bytearray(build_pdf(objects))
    open_at = pdf.index(b"/Contents ") + len(b"/Contents ")
    close = open_at + CAPACITY + 2
    span = f"[0 {open_at:010} {close:010} {len(pdf) - close:010}]"
    at = pdf.index(b"/ByteRange ") + len(b"/ByteRange ")
    pdf[at:at + len(span)] = span.encode()
    content = bytes(pdf[:open_at]) + bytes(pdf[close:])
    content_path = workdir / "content.bin"
    content_path.write_bytes(content)
    key_path = workdir / "key.pem"
    key_path.write_bytes(signer_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption()))
    cert_path = workdir / "signer.pem"
    cert_path.write_bytes(signer_cert.public_bytes(serialization.Encoding.PEM))
    cms_path = workdir / "cms.der"
    result = subprocess.run([
        "openssl", "cms", "-sign", "-binary", "-md", "sha256",
        "-in", str(content_path), "-signer", str(cert_path),
        "-inkey", str(key_path), "-certfile", str(ca_pem),
        "-outform", "DER", "-out", str(cms_path),
    ], capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(f"openssl cms failed: {result.stderr[-300:]}")
    hexed = cms_path.read_bytes().hex()
    if len(hexed) > CAPACITY:
        raise RuntimeError(f"cms hex {len(hexed)} exceeds capacity {CAPACITY}")
    pdf[open_at + 1:open_at + 1 + len(hexed)] = hexed.encode()
    return bytes(pdf)


def make_crl(issuer_cert, issuer_key, revoked_serials, last, next_):
    builder = (x509.CertificateRevocationListBuilder()
               .issuer_name(issuer_cert.subject)
               .last_update(last)
               .next_update(next_))
    for serial in revoked_serials:
        revoked = (x509.RevokedCertificateBuilder()
                   .serial_number(serial)
                   .revocation_date(last)
                   .build())
        builder = builder.add_revoked_certificate(revoked)
    return builder.sign(issuer_key, hashes.SHA256())


def make_ocsp(signer_cert, issuer_cert, responder_cert, responder_key,
              status, this_update, next_update):
    revoked = status == OCSPCertStatus.REVOKED
    builder = (OCSPResponseBuilder()
               .add_response(
                   cert=signer_cert,
                   issuer=issuer_cert,
                   algorithm=hashes.SHA256(),
                   cert_status=status,
                   this_update=this_update,
                   next_update=next_update,
                   revocation_time=this_update if revoked else None,
                   revocation_reason=x509.ReasonFlags.key_compromise if revoked else None)
               .responder_id(x509.ocsp.OCSPResponderEncoding.HASH, responder_cert))
    return builder.sign(responder_key, hashes.SHA256())


def main():
    root_key, int_key, signer_key = rsa_key(), rsa_key(), rsa_key()
    rogue_key = rsa_key()
    root = make_cert("Signet Revocation Root", cn("Signet Revocation Root"),
                     root_key, root_key, True, 2001)
    intermediate = make_cert("Signet Revocation Intermediate", root.subject,
                             root_key, int_key, True, 2002)
    signer = make_cert("Signet Revocation Signer", intermediate.subject,
                       int_key, signer_key, False, 2003, responder_extensions=True)
    rogue = make_cert("Signet Rogue Responder", cn("Signet Rogue Responder"),
                      rogue_key, rogue_key, False, 2004)
    # Impersonator copies the intermediate subject name verbatim under an
    # attacker key; embedding it must never authenticate revocation evidence.
    impersonator = make_cert("Signet Revocation Intermediate", intermediate.subject,
                             rogue_key, rogue_key, True, 2006)
    other_root_key = rsa_key()
    other_root = make_cert("Signet Other Root", cn("Signet Other Root"),
                           other_root_key, other_root_key, True, 2005)

    tmp = Path(tempfile.mkdtemp())
    ca_pem = tmp / "ca.pem"
    ca_pem.write_bytes(intermediate.public_bytes(serialization.Encoding.PEM))
    pdf = sign_pdf(tmp, signer, signer_key, ca_pem)

    rogue_pem = tmp / "rogueca.pem"
    rogue_pem.write_bytes(
        impersonator.public_bytes(serialization.Encoding.PEM)
        + intermediate.public_bytes(serialization.Encoding.PEM))
    rogue_pdf = sign_pdf(tmp, signer, signer_key, rogue_pem)

    artifacts = {"REVAC_PDF": pdf, "REVAC_ROGUE_PDF": rogue_pdf}
    crls = {
        "CRL_GOOD": make_crl(intermediate, int_key, [], NOW - DAY, NOW + 30 * DAY),
        "CRL_REVOKED": make_crl(intermediate, int_key, [signer.serial_number], NOW - DAY, NOW + 30 * DAY),
        "CRL_STALE": make_crl(intermediate, int_key, [], NOW - 40 * DAY, NOW - 10 * DAY),
        "CRL_WRONG_SCOPE": make_crl(other_root, other_root_key, [], NOW - DAY, NOW + 30 * DAY),
    }
    crls["CRL_ROGUE_SIGNED"] = make_crl(impersonator, rogue_key, [], NOW - DAY, NOW + 30 * DAY)
    for label, crl in crls.items():
        artifacts[label] = crl.public_bytes(serialization.Encoding.DER)

    ocsps = {
        "OCSP_GOOD": make_ocsp(signer, intermediate, intermediate, int_key,
                               OCSPCertStatus.GOOD, NOW - DAY, NOW + 30 * DAY),
        "OCSP_REVOKED": make_ocsp(signer, intermediate, intermediate, int_key,
                                  OCSPCertStatus.REVOKED, NOW - DAY, NOW + 30 * DAY),
        "OCSP_STALE": make_ocsp(signer, intermediate, intermediate, int_key,
                                OCSPCertStatus.GOOD, NOW - 40 * DAY, NOW - 10 * DAY),
        "OCSP_UNAUTHORIZED": make_ocsp(signer, intermediate, rogue, rogue_key,
                                       OCSPCertStatus.GOOD, NOW - DAY, NOW + 30 * DAY),
    }
    for label, response in ocsps.items():
        artifacts[label] = response.public_bytes(serialization.Encoding.DER)

    for label, cert in [("REVAC_ROOT_CA", root), ("REVAC_INTERMEDIATE_CA", intermediate),
                        ("REVAC_SIGNER_CERT", signer)]:
        artifacts[label] = cert.public_bytes(serialization.Encoding.DER)

    lines = [
        "//! Generated by scripts/generate_revocation_fixtures.py - synthetic test data only.",
        "//! Regenerate instead of editing; keys are ephemeral per generation run.",
        "// Constants are consumed by revocation-validation tests landing in stages.",
        "",
    ]
    for label, blob in artifacts.items():
        lines.append("#[allow(dead_code)]")
        lines.append(f"pub const {label}: &str = \"{blob.hex()}\";")
        lines.append("")
    OUT_MODULE.parent.mkdir(parents=True, exist_ok=True)
    OUT_MODULE.write_text("\n".join(lines), encoding="utf-8")
    print(f"wrote {OUT_MODULE} ({len(artifacts)} artifacts)")


if __name__ == "__main__":
    main()
