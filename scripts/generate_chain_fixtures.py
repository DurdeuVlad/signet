"""Generate synthetic certificate-chain fixtures for verification tests.

Writes tests/fixture_data/mod.rs with hex-encoded constants: three signed PDF
fixtures (valid chain, expired signer, untrusted chain) plus the DER hex of
the synthetic root and intermediate CA certificates and of the self-signed
signer embedded in the legacy VERIFY_CMS fixture.

Dev-time tool only: python-cryptography and openssl must be installed locally.
Generated artifacts are committed; CI never runs this script. Synthetic data
only - no real certificate, identity or private key material. Re-run after
changing fixture layout; output is not bit-deterministic across runs because
keys regenerate, but semantics are stable.
"""
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parent.parent
OUT_MODULE = ROOT / "tests" / "fixture_data" / "mod.rs"
CAPACITY = 20000  # hex characters reserved inside /Contents


def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def cn(common_name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def make_cert(subject, issuer_name, issuer_key, subject_key, ca, before, after, serial):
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
    return (
        x509.CertificateBuilder()
        .subject_name(cn(subject))
        .issuer_name(issuer_name)
        .public_key(subject_key.public_key())
        .serial_number(serial)
        .not_valid_before(before)
        .not_valid_after(after)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(usage, critical=True)
        .sign(issuer_key, hashes.SHA256())
    )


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


def signed_skeleton():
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
    return bytes(pdf), open_at, close


def sign_pdf(workdir, signer_label, certs, keys, intermediate_pem):
    pdf, open_at, close = signed_skeleton()
    content = pdf[:open_at] + pdf[close:]
    content_path = workdir / "content.bin"
    content_path.write_bytes(content)
    cms_path = workdir / "cms.der"
    command = [
        "openssl", "cms", "-sign", "-binary", "-md", "sha256",
        "-in", str(content_path),
        "-signer", str(certs[signer_label]["pem"]),
        "-inkey", str(keys[signer_label]),
        "-certfile", str(intermediate_pem),
        "-outform", "DER", "-out", str(cms_path),
    ]
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(f"openssl cms failed: {result.stderr[-300:]}")
    hexed = cms_path.read_bytes().hex()
    if len(hexed) > CAPACITY:
        raise RuntimeError(f"cms hex {len(hexed)} exceeds capacity {CAPACITY}")
    pdf = bytearray(pdf)
    pdf[open_at + 1:open_at + 1 + len(hexed)] = hexed.encode()
    return bytes(pdf)


def main():
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    before = now - timedelta(days=1000)
    after = now + timedelta(days=5000)
    expired_after = now - timedelta(days=10)

    keys = {}
    certs = {}
    root_key = rsa_key()
    root = make_cert("Signet Synthetic Root", cn("Signet Synthetic Root"), root_key,
                     root_key, True, before, after, 1000)
    int_key = rsa_key()
    intermediate = make_cert("Signet Synthetic Intermediate", root.subject, root_key,
                             int_key, True, before, after, 1001)
    sv_key = rsa_key()
    signer_valid = make_cert("Signet Synthetic Signer", intermediate.subject, int_key,
                             sv_key, False, before, after, 1002)
    se_key = rsa_key()
    signer_expired = make_cert("Signet Synthetic Expired", intermediate.subject, int_key,
                               se_key, False, before, expired_after, 1003)
    oroot_key = rsa_key()
    other_root = make_cert("Signet Synthetic Other Root", cn("Signet Synthetic Other Root"),
                           oroot_key, oroot_key, True, before, after, 2000)
    su_key = rsa_key()
    signer_untrusted = make_cert("Signet Synthetic Untrusted", other_root.subject,
                                 oroot_key, su_key, False, before, after, 2001)

    with tempfile.TemporaryDirectory() as tmp:
        workdir = Path(tmp)
        pem_of = {}
        for label, cert, key in [
            ("root", root, root_key), ("intermediate", intermediate, int_key),
            ("signer_valid", signer_valid, sv_key), ("signer_expired", signer_expired, se_key),
            ("other_root", other_root, oroot_key), ("signer_untrusted", signer_untrusted, su_key),
        ]:
            pem = workdir / f"{label}.crt"
            pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            key_path = workdir / f"{label}.key"
            key_path.write_bytes(key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption()))
            pem_of[label] = {"pem": pem}
            keys[label] = key_path
        intermediate_pem = pem_of["intermediate"]["pem"]

        fixtures = {
            "CHAIN_VALID_PDF": sign_pdf(workdir, "signer_valid", pem_of, keys, intermediate_pem),
            "CHAIN_EXPIRED_PDF": sign_pdf(workdir, "signer_expired", pem_of, keys, intermediate_pem),
            "CHAIN_UNTRUSTED_PDF": sign_pdf(workdir, "signer_untrusted", pem_of, keys, intermediate_pem),
        }

    OUT_MODULE.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "//! Generated by scripts/generate_chain_fixtures.py - synthetic test data only.",
        "//! Regenerate instead of editing; no real certificate or key material.",
        "#![allow(dead_code)]",
        "// Constants are consumed by chain-evaluation tests landing in stages.",
        "",
    ]
    for label, pdf in fixtures.items():
        lines.append("#[allow(dead_code)]")
        lines.append(f"pub const {label}: &str = \"{pdf.hex()}\";")
        lines.append("")
    for label, cert in [("SYNTHETIC_ROOT_CA", root), ("SYNTHETIC_INTERMEDIATE_CA", intermediate)]:
        der = cert.public_bytes(serialization.Encoding.DER).hex()
        lines.append("#[allow(dead_code)]")
        lines.append(f"pub const {label}: &str = \"{der}\";")
        lines.append("")
    OUT_MODULE.write_text("\n".join(lines), encoding="utf-8")
    print(f"wrote {OUT_MODULE} ({len(lines)} lines)")


if __name__ == "__main__":
    sys.exit(main())
